//  Copyright 2019 The Tari Project
//
//  Redistribution and use in source and binary forms, with or without modification, are permitted provided that the
//  following conditions are met:
//
//  1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following
//  disclaimer.
//
//  2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the
//  following disclaimer in the documentation and/or other materials provided with the distribution.
//
//  3. Neither the name of the copyright holder nor the names of its contributors may be used to endorse or promote
//  products derived from this software without specific prior written permission.
//
//  THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES,
//  INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
//  DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
//  SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
//  SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
//  WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE
//  USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

use std::{
    fmt::{Display, Formatter},
    sync::Arc,
    time::{SystemTime, UNIX_EPOCH},
};

use blake2::{Blake2b, digest::consts::U64};
use tari_common_types::types::{FixedHash, HashOutput, PrivateKey};
use tari_crypto::{hash_domain, hashing::DomainSeparatedHasher};
use tari_transaction_components::{
    helpers::borsh::SerializedSize,
    transaction_components::{Transaction, TransactionError},
    weight::TransactionWeight,
};
use tari_utilities::{ByteArray, hex::Hex};

hash_domain!(
    MempoolFeePriorityHashDomain,
    "com.tari.base_layer.core.mempool.fee_priority",
    1
);

/// Whether a list contains the same item twice
fn has_duplicates<T: Eq + std::hash::Hash>(items: &[T]) -> bool {
    let mut seen = std::collections::HashSet::with_capacity(items.len());
    items.iter().any(|item| !seen.insert(item))
}

/// Fee per 1,000 grams of `weight`, computed in `u128` so fees above `u64::MAX / 1000` do not saturate before dividing
/// by `weight` and invert priority ordering.
fn fee_per_gram_millis(transaction: &Transaction, weight: u64) -> Result<u64, TransactionError> {
    let total_fee = u128::from(transaction.body.get_total_fee()?.as_u64());
    let scaled = total_fee
        .saturating_mul(1000)
        .checked_div(u128::from(weight))
        .ok_or(TransactionError::ZeroWeight)?;
    Ok(u64::try_from(scaled).unwrap_or(u64::MAX))
}

/// Canonical 64-byte tie-breaker digest over the transaction's kernels, inputs, outputs, and offsets. Validates every
/// kernel's compressed public nonce up front and sorts each component list so unsorted Mimblewimble bodies produce the
/// same key while linear kernel-sum collisions remain distinct.
fn transaction_tie_breaker(transaction: &Transaction) -> Result<[u8; 64], TransactionError> {
    let mut kernels = Vec::with_capacity(transaction.body.kernels().len());
    for kernel in transaction.body.kernels() {
        kernel.excess_sig.get_compressed_public_nonce().to_public_key()?;
        kernels.push((
            kernel.excess_sig.get_compressed_public_nonce().as_bytes(),
            kernel.excess_sig.get_signature().as_bytes(),
            kernel.excess.as_bytes(),
            kernel.fee.as_u64().to_be_bytes(),
            kernel.lock_height.to_be_bytes(),
            kernel.features.bits(),
            kernel.burn_commitment.as_ref().map(ByteArray::as_bytes),
        ));
    }
    kernels.sort_unstable();

    let mut input_hashes: Vec<HashOutput> = transaction
        .body
        .inputs()
        .iter()
        .map(|input| input.output_hash())
        .collect();
    input_hashes.sort_unstable();

    let mut output_hashes: Vec<HashOutput> = transaction.body.outputs().iter().map(|output| output.hash()).collect();
    output_hashes.sort_unstable();

    let mut hasher = DomainSeparatedHasher::<Blake2b<U64>, MempoolFeePriorityHashDomain>::new_with_label("tie_breaker");
    hasher.update(u64::try_from(kernels.len()).unwrap_or(u64::MAX).to_be_bytes());
    for (nonce, sig, excess, fee_be, lock_be, features_bits, burn_commitment) in kernels {
        hasher.update(nonce);
        hasher.update(sig);
        hasher.update(excess);
        hasher.update(fee_be);
        hasher.update(lock_be);
        hasher.update([features_bits]);
        if let Some(commitment) = burn_commitment {
            hasher.update([1u8]);
            hasher.update(commitment);
        } else {
            hasher.update([0u8]);
        }
    }
    hasher.update(u64::try_from(input_hashes.len()).unwrap_or(u64::MAX).to_be_bytes());
    for hash in &input_hashes {
        hasher.update(hash.as_slice());
    }
    hasher.update(u64::try_from(output_hashes.len()).unwrap_or(u64::MAX).to_be_bytes());
    for hash in &output_hashes {
        hasher.update(hash.as_slice());
    }
    hasher.update(transaction.offset.as_bytes());
    hasher.update(transaction.script_offset.as_bytes());

    let digest = hasher.finalize();
    let mut out = [0u8; 64];
    out.copy_from_slice(digest.as_ref());
    Ok(out)
}

/// Create a unique unspent transaction priority based on the transaction fee, insertion timestamp, and canonical
/// transaction digest so it can be used as a unique key in a `BTreeMap`.
#[derive(PartialEq, Eq, PartialOrd, Ord, Debug, Clone)]
pub struct FeePriority(Vec<u8>);

impl FeePriority {
    pub fn new(transaction: &Transaction, insert_epoch: u64, weight: u64) -> Result<Self, TransactionError> {
        let fee_per_byte = fee_per_gram_millis(transaction, weight)?;
        // Big-endian used here, the MSB is in the starting index. The ordering for Vec<u8> is taken from elements left
        // to right and the unconfirmed pool expects the lowest priority to be sorted lowest to highest in the
        // BTreeMap
        let fee_priority = fee_per_byte.to_be_bytes();
        let age_priority = u64::MAX.saturating_sub(insert_epoch).to_be_bytes();
        let tie_breaker = transaction_tie_breaker(transaction)?;

        let mut priority = vec![0u8; 80];
        priority
            .get_mut(..8)
            .expect("Already checked")
            .copy_from_slice(&fee_priority);
        priority
            .get_mut(8..16)
            .expect("Already checked")
            .copy_from_slice(&age_priority);
        priority
            .get_mut(16..80)
            .expect("Already checked")
            .copy_from_slice(&tie_breaker);
        Ok(Self(priority))
    }
}

/// A prioritized transaction includes a transaction and the calculated priority of the transaction.
#[derive(Clone)]
pub struct PrioritizedTransaction {
    pub key: usize,
    pub transaction: Arc<Transaction>,
    pub priority: FeePriority,
    pub fee_per_byte: u64,
    pub weight: u64,
    /// The borsh-serialized size of the transaction body in bytes, computed once on insert. Used as an estimate of
    /// the bytes the transaction adds to a block body.
    pub body_size: usize,
    /// The hashes of the outputs this transaction spends, computed once on insert, so that conflict checks during
    /// block template selection are set lookups rather than hashing
    pub input_hashes: Vec<HashOutput>,
    /// The hashes of the outputs this transaction produces, computed once on insert
    pub output_hashes: Vec<HashOutput>,
    /// The (compressed) commitments of the outputs this transaction produces, as 32-byte keys, computed once on insert
    pub output_commitments: Vec<FixedHash>,
    /// The excess signature scalars of this transaction's kernels (the key of the pool's signature index)
    pub kernel_signatures: Vec<PrivateKey>,
    /// The (compressed) excesses of this transaction's kernels, as 32-byte keys, computed once on insert
    pub kernel_excesses: Vec<FixedHash>,
    /// Whether this transaction on its own spends an output twice, or repeats an output, commitment, kernel signature
    /// or kernel excess (computed once on insert): it can never be in a valid block
    pub has_internal_duplicates: bool,
    pub dependent_output_hashes: Vec<HashOutput>,
    /// The lowest height of a block this transaction can be in: the highest of its input maturities and kernel lock
    /// heights
    pub min_height: u64,
}

impl PrioritizedTransaction {
    pub fn new(
        key: usize,
        weighting: &TransactionWeight,
        transaction: Arc<Transaction>,
        dependent_outputs: Option<Vec<HashOutput>>,
    ) -> Result<PrioritizedTransaction, TransactionError> {
        let weight = transaction.calculate_weight(weighting)?;
        let body_size = transaction
            .body
            .get_serialized_size()
            .map_err(|e| TransactionError::SerializationError(e.to_string()))?;
        let input_hashes: Vec<HashOutput> = transaction
            .body
            .inputs()
            .iter()
            .map(|input| input.output_hash())
            .collect();
        let output_hashes: Vec<HashOutput> = transaction.body.outputs().iter().map(|output| output.hash()).collect();
        let output_commitments = transaction
            .body
            .outputs()
            .iter()
            .map(|output| FixedHash::try_from(output.commitment.as_bytes()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| TransactionError::SerializationError(e.to_string()))?;
        let kernel_signatures: Vec<PrivateKey> = transaction
            .body
            .kernels()
            .iter()
            .map(|kernel| kernel.excess_sig.get_signature().clone())
            .collect();
        let kernel_excesses = transaction
            .body
            .kernels()
            .iter()
            .map(|kernel| FixedHash::try_from(kernel.excess.as_bytes()))
            .collect::<Result<Vec<_>, _>>()
            .map_err(|e| TransactionError::SerializationError(e.to_string()))?;
        let vn_output_keys = transaction
            .body
            .outputs()
            .iter()
            .filter_map(|output| {
                let features = output.features.sidechain_feature.as_ref()?;
                let public_key = features
                    .validator_node_registration()
                    .map(|reg| reg.public_key())
                    .or_else(|| features.validator_node_exit().map(|exit| exit.public_key()))?;
                Some((
                    features.sidechain_public_key().map(ByteArray::as_bytes),
                    public_key.as_bytes(),
                ))
            })
            .collect::<Vec<_>>();
        let mut min_height = 0;
        let mut has_compact_input = false;
        for input in transaction.body.inputs() {
            // A compact input has no features; such a transaction never passes validation and must never be selected
            // into a block template.
            if let Ok(features) = input.features() {
                min_height = min_height.max(features.maturity);
            } else {
                has_compact_input = true;
            }
        }
        let has_internal_duplicates = has_compact_input ||
            has_duplicates(&input_hashes) ||
            has_duplicates(&output_hashes) ||
            has_duplicates(&output_commitments) ||
            has_duplicates(&kernel_signatures) ||
            has_duplicates(&kernel_excesses) ||
            has_duplicates(&vn_output_keys);
        for kernel in transaction.body.kernels() {
            min_height = min_height.max(kernel.lock_height);
        }
        let insert_epoch = match SystemTime::now().duration_since(UNIX_EPOCH) {
            Ok(n) => n.as_secs(),
            Err(_) => 0,
        };
        let fee_per_byte = fee_per_gram_millis(&transaction, weight)?;
        Ok(Self {
            key,
            priority: FeePriority::new(&transaction, insert_epoch, weight)?,
            fee_per_byte,
            weight,
            body_size,
            input_hashes,
            output_hashes,
            output_commitments,
            kernel_signatures,
            kernel_excesses,
            has_internal_duplicates,
            transaction,
            dependent_output_hashes: dependent_outputs.unwrap_or_default(),
            min_height,
        })
    }
}

impl Display for PrioritizedTransaction {
    fn fmt(&self, f: &mut Formatter<'_>) -> std::fmt::Result {
        let sig_hex = self
            .transaction
            .first_kernel_excess_sig()
            .map(|sig| sig.get_signature().to_hex())
            .unwrap_or_else(|| "No kernels!".to_string());
        write!(f, "{} (weight: {}, internal key: {})", sig_hex, self.weight, self.key)
    }
}

#[cfg(test)]
mod tests {
    // Overflow in test code panics, which is the desired failure mode for a test.
    #![allow(clippy::arithmetic_side_effects)]
    use tari_common_types::types::UncompressedPublicKey;
    use tari_transaction_components::{
        key_manager::KeyManager,
        tari_amount::{MicroMinotari, T, uT},
        test_helpers::create_tx,
    };

    use super::*;
    fn create_tx_with_fee(fee_per_gram: MicroMinotari, key_manager: &KeyManager) -> Transaction {
        let (tx, _, _) =
            create_tx(10 * T, fee_per_gram, 0, 1, 0, 1, Default::default(), key_manager).expect("Failed to get tx");
        tx
    }

    #[tokio::test]
    async fn fee_increases_priority() {
        let key_manager = KeyManager::new_random().unwrap();
        let weighting = TransactionWeight::latest();
        let epoch = u64::MAX / 2;
        let tx = create_tx_with_fee(2 * uT, &key_manager);
        let p1 = FeePriority::new(&tx, epoch, tx.calculate_weight(&weighting).expect("Failed to get tx")).unwrap();

        let tx = create_tx_with_fee(3 * uT, &key_manager);
        let p2 = FeePriority::new(&tx, epoch, tx.calculate_weight(&weighting).expect("Failed to get tx")).unwrap();

        assert!(p2 > p1);
    }

    #[tokio::test]
    async fn age_increases_priority() {
        let key_manager = KeyManager::new_random().unwrap();
        let weighting = TransactionWeight::latest();
        let epoch = u64::MAX / 2;
        let tx = create_tx_with_fee(2 * uT, &key_manager);
        let p1 = FeePriority::new(&tx, epoch, tx.calculate_weight(&weighting).expect("Failed to get tx")).unwrap();

        let tx = create_tx_with_fee(2 * uT, &key_manager);
        let p2 = FeePriority::new(
            &tx,
            epoch - 1,
            tx.calculate_weight(&weighting).expect("Failed to get tx"),
        )
        .unwrap();

        assert!(p2 > p1);
    }

    #[test]
    fn prioritized_from_empty_transaction() {
        let weighting = TransactionWeight::latest();
        match PrioritizedTransaction::new(
            0,
            &weighting,
            Arc::new(Transaction::new(
                vec![],
                vec![],
                vec![],
                Default::default(),
                Default::default(),
            )),
            None,
        ) {
            Ok(_) => panic!("Empty transaction should not be valid"),
            Err(e) => assert_eq!(e, TransactionError::ZeroWeight),
        }
    }

    #[test]
    fn fee_priority_with_zero_weight() {
        let weight = 0;
        match FeePriority::new(
            &Transaction::new(vec![], vec![], vec![], Default::default(), Default::default()),
            SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs(),
            weight,
        ) {
            Ok(_) => panic!("Empty transaction should not be valid"),
            Err(e) => assert_eq!(e, TransactionError::ZeroWeight),
        }
    }

    #[tokio::test]
    async fn priority_is_by_real_weight() {
        let key_manager = KeyManager::new_random().unwrap();
        let weighting = TransactionWeight::latest();
        for (inputs, outputs) in [(1, 1), (2, 1), (5, 2), (12, 1), (40, 1)] {
            let (tx, _, _) = create_tx(10 * T, 5 * uT, 0, inputs, 0, outputs, Default::default(), &key_manager)
                .expect("Failed to get tx");
            let weight = tx.calculate_weight(&weighting).unwrap();
            let fee = tx.body.get_total_fee().unwrap().as_u64();
            let ptx = PrioritizedTransaction::new(0, &weighting, Arc::new(tx), None).unwrap();
            // Unchanged: priority and fee per gram use the real weight, however byte-heavy the transaction is
            assert_eq!(ptx.weight, weight);
            assert_eq!(
                ptx.fee_per_byte,
                fee * 1000 / weight,
                "{inputs} input(s), {outputs} output(s)"
            );
            let expected = FeePriority::new(&ptx.transaction, 0, weight).unwrap();
            assert_eq!(ptx.priority.0.get(..8), expected.0.get(..8));
        }
    }

    #[tokio::test]
    async fn large_fee_does_not_saturate_or_invert_fee_priority() {
        use tari_common_types::types::{CompressedCommitment, CompressedPublicKey, CompressedSignature};
        use tari_crypto::keys::PublicKey as _;
        use tari_transaction_components::transaction_components::{KernelBuilder, KernelFeatures};

        let key_manager = KeyManager::new_random().unwrap();
        let weighting = TransactionWeight::latest();
        let (mut tx_high_rate, _, _) =
            create_tx(10 * T, 1 * uT, 0, 2, 0, 1, Default::default(), &key_manager).expect("Failed to get tx");
        let (mut tx_low_rate, _, _) =
            create_tx(10 * T, 1 * uT, 0, 1, 0, 1, Default::default(), &key_manager).expect("Failed to get tx");

        let make_kernel = |fee: u64, seed: u64| {
            let sk = PrivateKey::from(seed);
            let nonce_sk = PrivateKey::from(seed + 100);
            let excess = CompressedCommitment::from_public_key(UncompressedPublicKey::from_secret_key(&sk));
            let sig = CompressedSignature::new(CompressedPublicKey::from_secret_key(&nonce_sk), sk);
            KernelBuilder::new()
                .with_fee(MicroMinotari(fee))
                .with_features(KernelFeatures::empty())
                .with_lock_height(0)
                .with_excess(&excess)
                .with_signature(sig)
                .build()
                .unwrap()
        };

        // 21.0B T / 79g > 18.5B T / 71g, yet both fees * 1000 overflow u64::MAX and previously inverted ordering
        let fee_high = 21_000_000_000_000_000u64;
        let fee_low = 18_500_000_000_000_000u64;
        tx_high_rate.body = tari_transaction_components::aggregated_body::AggregateBody::new_unsorted(
            tx_high_rate.body.inputs().clone(),
            tx_high_rate.body.outputs().clone(),
            vec![make_kernel(fee_high, 1)],
        );
        tx_low_rate.body = tari_transaction_components::aggregated_body::AggregateBody::new_unsorted(
            tx_low_rate.body.inputs().clone(),
            tx_low_rate.body.outputs().clone(),
            vec![make_kernel(fee_low, 2)],
        );

        let w_high = tx_high_rate.calculate_weight(&weighting).unwrap();
        let w_low = tx_low_rate.calculate_weight(&weighting).unwrap();
        let expected_high = u64::try_from(u128::from(fee_high) * 1000 / u128::from(w_high)).unwrap();
        let expected_low = u64::try_from(u128::from(fee_low) * 1000 / u128::from(w_low)).unwrap();
        assert!(expected_high > expected_low);

        let epoch = u64::MAX / 2;
        let p_high = FeePriority::new(&tx_high_rate, epoch, w_high).unwrap();
        let p_low = FeePriority::new(&tx_low_rate, epoch, w_low).unwrap();
        assert!(p_high > p_low, "higher fee-per-gram tx must sort higher");

        let ptx_high = PrioritizedTransaction::new(0, &weighting, Arc::new(tx_high_rate), None).unwrap();
        let ptx_low = PrioritizedTransaction::new(1, &weighting, Arc::new(tx_low_rate), None).unwrap();
        assert_eq!(ptx_high.fee_per_byte, expected_high);
        assert_eq!(ptx_low.fee_per_byte, expected_low);
        assert!(ptx_high.fee_per_byte > ptx_low.fee_per_byte);
    }

    #[tokio::test]
    async fn linear_kernel_sum_collision_produces_distinct_fee_priorities_and_preserves_pool_consistency() {
        use tari_common_types::types::{CompressedCommitment, CompressedPublicKey, CompressedSignature};
        use tari_crypto::keys::PublicKey as _;
        use tari_transaction_components::transaction_components::{KernelBuilder, KernelFeatures};

        use crate::mempool::unconfirmed_pool::{InsertOutcome, UnconfirmedPool, UnconfirmedPoolConfig};

        let key_manager = KeyManager::new_random().unwrap();
        let weighting = TransactionWeight::latest();
        let (base_a, _, _) =
            create_tx(10 * T, 2 * uT, 0, 1, 0, 1, Default::default(), &key_manager).expect("Failed to get tx");
        let (base_b, _, _) =
            create_tx(10 * T, 2 * uT, 0, 1, 0, 1, Default::default(), &key_manager).expect("Failed to get tx");

        let make_kernel = |nonce_scalar: PrivateKey, sig_scalar: PrivateKey, excess_seed: u64, fee: u64| {
            let excess_sk = PrivateKey::from(excess_seed);
            let excess = CompressedCommitment::from_public_key(UncompressedPublicKey::from_secret_key(&excess_sk));
            let nonce_pk = CompressedPublicKey::from_secret_key(&nonce_scalar);
            let sig = CompressedSignature::new(nonce_pk, sig_scalar);
            KernelBuilder::new()
                .with_fee(MicroMinotari(fee))
                .with_features(KernelFeatures::empty())
                .with_lock_height(0)
                .with_excess(&excess)
                .with_signature(sig)
                .build()
                .unwrap()
        };

        let r1 = PrivateKey::from(10u64);
        let r2 = PrivateKey::from(20u64);
        let delta_r = PrivateKey::from(3u64);
        let s1 = PrivateKey::from(100u64);
        let s2 = PrivateKey::from(200u64);
        let delta_s = PrivateKey::from(7u64);

        // (r1 + r2) == (r1 + delta_r) + (r2 - delta_r) and (s1 + s2) == (s1 + delta_s) + (s2 - delta_s)
        let tx_a = Arc::new(Transaction::new(
            base_a.body.inputs().clone(),
            base_a.body.outputs().clone(),
            vec![
                make_kernel(r1.clone(), s1.clone(), 1, 50),
                make_kernel(r2.clone(), s2.clone(), 2, 50),
            ],
            base_a.offset,
            base_a.script_offset,
        ));
        let tx_b = Arc::new(Transaction::new(
            base_b.body.inputs().clone(),
            base_b.body.outputs().clone(),
            vec![
                make_kernel(&r1 + &delta_r, &s1 + &delta_s, 3, 50),
                make_kernel(&r2 - &delta_r, &s2 - &delta_s, 4, 50),
            ],
            base_b.offset,
            base_b.script_offset,
        ));

        let weight = tx_a.calculate_weight(&weighting).unwrap();
        assert_eq!(weight, tx_b.calculate_weight(&weighting).unwrap());
        let epoch = u64::MAX / 2;
        assert_ne!(
            FeePriority::new(&tx_a, epoch, weight).unwrap(),
            FeePriority::new(&tx_b, epoch, weight).unwrap()
        );

        let now_secs = || SystemTime::now().duration_since(UNIX_EPOCH).unwrap().as_secs();
        for _ in 0..3 {
            let start = now_secs();
            let mut pool = UnconfirmedPool::new(UnconfirmedPoolConfig {
                storage_capacity: 10,
                weight_tx_skip_count: 3,
                min_fee: 0,
            });
            assert_eq!(
                pool.insert(tx_a.clone(), None, &weighting).unwrap(),
                InsertOutcome::Inserted
            );
            assert_eq!(
                pool.insert(tx_b.clone(), None, &weighting).unwrap(),
                InsertOutcome::Inserted
            );
            if now_secs() != start {
                continue;
            }
            assert_eq!(pool.len(), 2);
            assert!(pool.check_data_consistency());
            return;
        }
        panic!("clock second advanced on every attempt");
    }

    #[tokio::test]
    async fn duplicate_validator_node_outputs_and_compact_inputs_are_marked_self_invalid() {
        use tari_common_types::{epoch::VnEpoch, types::CompressedPublicKey};
        use tari_crypto::keys::SecretKey as _;
        use tari_script::ExecutionStack;
        use tari_transaction_components::transaction_components::{
            OutputFeatures,
            SpentOutput,
            TransactionInput,
            ValidatorNodeSignature,
        };

        use crate::mempool::unconfirmed_pool::{InsertOutcome, UnconfirmedPool, UnconfirmedPoolConfig};

        let key_manager = KeyManager::new_random().unwrap();
        let weighting = TransactionWeight::latest();

        // 1. Single transaction carrying two registration outputs for the same validator node public key
        let (honest, _, _) =
            create_tx(10 * T, 2 * uT, 0, 1, 0, 1, Default::default(), &key_manager).expect("Failed to get tx");
        let honest = Arc::new(honest);

        let vn_sk = PrivateKey::random(&mut rand::rng());
        let claim = CompressedPublicKey::from_secret_key(&vn_sk);
        let vn_sig = ValidatorNodeSignature::sign_for_registration(&vn_sk, 0x10, None, &claim, VnEpoch(10));
        let vn_features = OutputFeatures::for_validator_node_registration(vn_sig, claim, None, VnEpoch(10));
        let (mut dup_vn_raw, _, _) =
            create_tx(10 * T, 50 * uT, 0, 1, 0, 2, vn_features, &key_manager).expect("Failed to get tx");
        dup_vn_raw.body.sort();
        let dup_vn_tx = Arc::new(dup_vn_raw);

        let dup_vn_ptx = PrioritizedTransaction::new(0, &weighting, dup_vn_tx.clone(), None).unwrap();
        assert!(
            dup_vn_ptx.has_internal_duplicates,
            "duplicate validator-node registration outputs in one tx must be marked self-invalid"
        );

        // 2. Transaction containing an unhydrated compact input
        let (compact_base, _, _) =
            create_tx(10 * T, 50 * uT, 0, 1, 0, 1, Default::default(), &key_manager).expect("Failed to get tx");
        let compact_input = TransactionInput::new_current_version(
            SpentOutput::OutputHash(compact_base.body.inputs().first().unwrap().output_hash()),
            ExecutionStack::default(),
            Default::default(),
        );
        let compact_tx = Arc::new(Transaction::new(
            vec![compact_input],
            compact_base.body.outputs().clone(),
            compact_base.body.kernels().clone(),
            compact_base.offset,
            compact_base.script_offset,
        ));
        let compact_ptx = PrioritizedTransaction::new(1, &weighting, compact_tx.clone(), None).unwrap();
        assert!(
            compact_ptx.has_internal_duplicates,
            "compact input transaction must be marked self-invalid"
        );

        let mut pool = UnconfirmedPool::new(UnconfirmedPoolConfig {
            storage_capacity: 10,
            weight_tx_skip_count: 3,
            min_fee: 0,
        });
        assert_eq!(
            pool.insert(honest.clone(), None, &weighting).unwrap(),
            InsertOutcome::Inserted
        );
        assert_eq!(
            pool.insert(dup_vn_tx.clone(), None, &weighting).unwrap(),
            InsertOutcome::Inserted
        );
        assert_eq!(
            pool.insert(compact_tx.clone(), None, &weighting).unwrap(),
            InsertOutcome::Inserted
        );

        let retrieved = pool
            .fetch_highest_priority_txs(u64::MAX, 127_795)
            .unwrap()
            .retrieved_transactions;
        assert!(retrieved.contains(&honest));
        assert!(!retrieved.contains(&dup_vn_tx));
        assert!(!retrieved.contains(&compact_tx));
    }
}
