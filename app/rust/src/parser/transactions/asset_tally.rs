/*******************************************************************************
*   (c) 2018-2026 Zondax AG
*
*  Licensed under the Apache License, Version 2.0 (the "License");
*  you may not use this file except in compliance with the License.
*  You may obtain a copy of the License at
*
*      http://www.apache.org/licenses/LICENSE-2.0
*
*  Unless required by applicable law or agreed to in writing, software
*  distributed under the License is distributed on an "AS IS" BASIS,
*  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
*  See the License for the specific language governing permissions and
*  limitations under the License.
********************************************************************************/
//! What a transaction consumes and produces of each asset it moves, without
//! a table: there is no limit on how many assets a transaction may move.
//!
//! Each distinct asset is identified by its first appearance in a fixed walk
//! of the flows, and its sums are computed by walking the flows again. That
//! is O(n^2) over lists the parser already bounds, with no heap and a few
//! words of stack.

use crate::parser::{asset_id::ASSET_ID_LEN, ParserError};

/// A list of flows - (is an input, asset, amount) - that can be walked any
/// number of times, always in the same order.
///
/// `visit` is generic rather than taking a `&mut dyn FnMut`: a trait
/// object's vtable holds absolute addresses that nothing relocates on the
/// device (see Transaction::visit_flows). The trait is only ever used
/// through generics, never as a trait object.
pub trait Flows {
    fn visit<F: FnMut(bool, [u8; ASSET_ID_LEN], u64)>(&self, f: &mut F);
}

/// Call `f(asset, consumed, produced)` once per distinct asset, in the order
/// the assets first appear, until it returns false.
///
/// Refuses (and stops at) an asset whose consumed or produced sum overflows
/// a u64: avalanchego's flow check refuses those too.
pub fn visit_assets<S, F>(flows: &S, f: &mut F) -> Result<(), ParserError>
where
    S: Flows,
    F: FnMut(&[u8; ASSET_ID_LEN], u64, u64) -> bool,
{
    let mut result = Ok(());
    let mut done = false;
    let mut k = 0usize;

    flows.visit(&mut |_, asset, _| {
        let at = k;
        k += 1;
        if done || result.is_err() {
            return;
        }

        // Is this the asset's first appearance, and if so what does the
        // transaction consume and produce of it? Every earlier appearance
        // comes before position `at` in the walk, so it is seen before
        // anything is summed.
        let mut j = 0usize;
        let mut first = true;
        let (mut consumed, mut produced) = (Some(0u64), Some(0u64));
        flows.visit(&mut |is_input, other, amount| {
            let here = j;
            j += 1;
            if !first || other != asset {
                return;
            }
            if here < at {
                first = false;
            } else if is_input {
                consumed = consumed.and_then(|c| c.checked_add(amount));
            } else {
                produced = produced.and_then(|p| p.checked_add(amount));
            }
        });

        if !first {
            return;
        }
        match (consumed, produced) {
            (Some(consumed), Some(produced)) => done = !f(&asset, consumed, produced),
            _ => result = Err(ParserError::OperationOverflows),
        }
    });

    result
}

/// Refuse flows whose sums overflow, or that produce more of an asset than
/// they consume: such a transaction is not valid, and what it burns could
/// not be shown. An overflow anywhere is reported before an imbalance.
pub fn check_balanced<S: Flows>(flows: &S) -> Result<(), ParserError> {
    let mut balanced = true;
    visit_assets(flows, &mut |_, consumed, produced| {
        balanced &= produced <= consumed;
        true
    })?;
    if balanced {
        Ok(())
    } else {
        Err(ParserError::UnexpectedType)
    }
}

/// The number of distinct assets
pub fn count_assets<S: Flows>(flows: &S) -> Result<usize, ParserError> {
    let mut count = 0usize;
    visit_assets(flows, &mut |_, _, _| {
        count += 1;
        true
    })?;
    Ok(count)
}

/// The `n`th distinct asset, and the sum of what is produced of it
pub fn nth_produced<S: Flows>(
    flows: &S,
    n: usize,
) -> Result<Option<([u8; ASSET_ID_LEN], u64)>, ParserError> {
    let mut seen = 0usize;
    let mut found = None;
    visit_assets(flows, &mut |asset, _, produced| {
        if seen == n {
            found = Some((*asset, produced));
            return false;
        }
        seen += 1;
        true
    })?;
    Ok(found)
}

/// The number of assets of which more is consumed than produced
pub fn count_burning<S: Flows>(flows: &S) -> Result<usize, ParserError> {
    let mut count = 0usize;
    visit_assets(flows, &mut |_, consumed, produced| {
        if consumed > produced {
            count += 1;
        }
        true
    })?;
    Ok(count)
}

/// The `n`th asset that burns something, and how much it burns
pub fn nth_burning<S: Flows>(
    flows: &S,
    n: usize,
) -> Result<Option<([u8; ASSET_ID_LEN], u64)>, ParserError> {
    let mut seen = 0usize;
    let mut found = None;
    visit_assets(flows, &mut |asset, consumed, produced| {
        if consumed <= produced {
            return true;
        }
        if seen == n {
            found = Some((*asset, consumed - produced));
            return false;
        }
        seen += 1;
        true
    })?;
    Ok(found)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::prelude::v1::*;

    struct List(Vec<(bool, [u8; 32], u64)>);

    impl Flows for List {
        fn visit<F: FnMut(bool, [u8; 32], u64)>(&self, f: &mut F) {
            for &(is_input, asset, amount) in &self.0 {
                f(is_input, asset, amount)
            }
        }
    }

    #[test]
    fn tally_per_asset() {
        let (a, b) = ([1; 32], [2; 32]);
        let mut flows = List(vec![
            (true, a, 10),
            (false, b, 3),
            (true, b, 5),
            (false, a, 10),
        ]);

        // in order of first appearance
        assert_eq!(count_assets(&flows), Ok(2));
        assert_eq!(nth_produced(&flows, 0), Ok(Some((a, 10))));
        assert_eq!(nth_produced(&flows, 1), Ok(Some((b, 3))));
        assert_eq!(nth_produced(&flows, 2), Ok(None));
        assert!(check_balanced(&flows).is_ok());
        // a burns nothing, b burns 2
        assert_eq!(count_burning(&flows), Ok(1));
        assert_eq!(nth_burning(&flows, 0), Ok(Some((b, 2))));
        assert_eq!(nth_burning(&flows, 1), Ok(None));

        // producing more than consumed is refused
        flows.0.push((false, a, 1));
        assert_eq!(check_balanced(&flows), Err(ParserError::UnexpectedType));
    }

    /// There used to be a limit of 8 assets, from a fixed-size table; any
    /// number is counted now, each once.
    #[test]
    fn any_number_of_assets() {
        let mut flows = List(vec![]);
        for i in 0..40u8 {
            flows.0.push((true, [i; 32], 10 + i as u64));
        }
        // outputs in reverse order, and the asset 0 again as an input
        for i in (0..40u8).rev() {
            flows.0.push((false, [i; 32], 10));
        }
        flows.0.push((true, [0; 32], 1));

        assert_eq!(count_assets(&flows), Ok(40));
        assert!(check_balanced(&flows).is_ok());
        // asset 0 burns 0 + 1, every other asset i burns i
        assert_eq!(count_burning(&flows), Ok(40));
        assert_eq!(nth_burning(&flows, 0), Ok(Some(([0; 32], 1))));
        assert_eq!(nth_burning(&flows, 39), Ok(Some(([39; 32], 39))));
        assert_eq!(nth_burning(&flows, 40), Ok(None));
        assert_eq!(nth_produced(&flows, 17), Ok(Some(([17; 32], 10))));
    }

    #[test]
    fn overflow_is_refused_before_imbalance() {
        let flows = List(vec![
            (false, [1; 32], 5), // produces more than it consumes
            (true, [2; 32], u64::MAX),
            (true, [2; 32], 1), // overflows
        ]);
        assert_eq!(check_balanced(&flows), Err(ParserError::OperationOverflows));
        assert_eq!(count_assets(&flows), Err(ParserError::OperationOverflows));

        let flows = List(vec![(false, [1; 32], u64::MAX), (false, [1; 32], 1)]);
        assert_eq!(
            nth_produced(&flows, 0),
            Err(ParserError::OperationOverflows)
        );
    }
}
