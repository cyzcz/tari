// Copyright 2021. The Tari Project
//
// Redistribution and use in source and binary forms, with or without modification, are permitted provided that the
// following conditions are met:
//
// 1. Redistributions of source code must retain the above copyright notice, this list of conditions and the following
// disclaimer.
//
// 2. Redistributions in binary form must reproduce the above copyright notice, this list of conditions and the
// following disclaimer in the documentation and/or other materials provided with the distribution.
//
// 3. Neither the name of the copyright holder nor the names of its contributors may be used to endorse or promote
// products derived from this software without specific prior written permission.
//
// THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES,
// INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
// DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
// SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR
// SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY,
// WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE
// USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.

pub const SAFETY_HEIGHT_MARGIN: u64 = 100;

use std::sync::Arc;

use log::*;
use tari_common_types::types::FixedHash;
use tari_transaction_key_manager::legacy_key_manager::LegacyTransactionKeyManagerInterface;

use crate::{
    OperationId,
    output_manager_service::handle::OutputManagerHandle,
    transaction_service::{
        config::TransactionServiceConfig,
        handle::{TransactionEvent, TransactionEventSender},
        storage::{
            database::{TransactionBackend, TransactionDatabase},
            models::CompletedTransaction,
        },
    },
};
const LOG_TARGET: &str = "wallet::transaction_service::protocols::validation_protocol";

#[allow(clippy::too_many_lines)]
pub async fn check_detected_transactions<
    TBackend: 'static + TransactionBackend,
    KM: LegacyTransactionKeyManagerInterface,
>(
    mut output_manager: OutputManagerHandle<KM>,
    db: TransactionDatabase<TBackend>,
    event_publisher: TransactionEventSender,
    config: TransactionServiceConfig,
    tip_height: u64,
) {
    debug!(target: LOG_TARGET, "Checking detected (onesided, imported, coinbase unconf) transactions");
    // Reorged faux transactions cannot be detected by excess signature, thus use last known confirmed transaction
    // height or current tip height with safety margin to determine if these should be returned
    let last_mined_transaction = db.fetch_last_mined_transaction().unwrap_or_default();
    let check_height = if let Some(tx) = last_mined_transaction {
        tx.mined_height
            .unwrap_or(tip_height)
            .min(tip_height)
            .saturating_sub(SAFETY_HEIGHT_MARGIN)
    } else {
        tip_height.saturating_sub(SAFETY_HEIGHT_MARGIN)
    };

    let mut all_detected_transactions: Vec<CompletedTransaction> = match db.get_imported_transactions() {
        Ok(txs) => txs,
        Err(e) => {
            error!(target: LOG_TARGET, "Problem retrieving imported transactions: {e}");
            Vec::new()
        },
    };
    debug!(
        target: LOG_TARGET,
        "Checking {} imported transactions",
        all_detected_transactions.len()
    );
    let mut unconfirmed_detected = match db.get_unconfirmed_detected_transactions() {
        Ok(txs) => txs,
        Err(e) => {
            error!(
                target: LOG_TARGET,
                "Problem retrieving unconfirmed detected transactions: {e}"
            );
            Vec::new()
        },
    };
    debug!(
        target: LOG_TARGET,
        "Checking {} unconfirmed detected transactions",
        unconfirmed_detected.len()
    );
    all_detected_transactions.append(&mut unconfirmed_detected);

    let mut unmined_coinbases_detected = match db.get_unmined_coinbase_transactions(check_height) {
        Ok(txs) => txs,
        Err(e) => {
            error!(
                target: LOG_TARGET,
                "Problem retrieving unmined coinbase transactions: {e}"
            );
            Vec::new()
        },
    };
    debug!(
        target: LOG_TARGET,
        "Checking {} unmined coinbase detected transactions",
        unmined_coinbases_detected.len()
    );
    all_detected_transactions.append(&mut unmined_coinbases_detected);

    let mut confirmed_dectected = match db.get_confirmed_detected_transactions_from_height(check_height) {
        Ok(txs) => txs,
        Err(e) => {
            error!(
                target: LOG_TARGET,
                "Problem retrieving confirmed detected transactions: {e}"
            );
            Vec::new()
        },
    };
    debug!(
        target: LOG_TARGET,
        "Checking {} confirmed detected transactions",
        confirmed_dectected.len()
    );
    all_detected_transactions.append(&mut confirmed_dectected);

    let mut state_changed = false;
    for tx in all_detected_transactions {
        let output_info_for_tx_id = match output_manager.get_output_info_for_tx_id(tx.tx_id).await {
            Ok(s) => s,
            Err(e) => {
                error!(target: LOG_TARGET, "Problem retrieving output statuses for TxId {}: {e}", tx.tx_id);
                continue;
            },
        };
        debug!(
            target: LOG_TARGET,
            "TxId: {}, {:?} ",
            tx.tx_id, output_info_for_tx_id
        );
        let height_or_block_changed = tx.mined_height != output_info_for_tx_id.mined_height ||
            tx.mined_in_block != output_info_for_tx_id.block_hash;
        trace!(
            target: LOG_TARGET,
            "TxId: {}, {:?} ",
            tx.tx_id, output_info_for_tx_id
        );
        if output_info_for_tx_id.mined_height.is_none() || output_info_for_tx_id.block_hash.is_none() {
            // this means the transaction is not detected as mined
            if tx.mined_height.is_some() || tx.mined_in_block.is_some() || tx.status.is_confirmed() {
                state_changed = true;
            }
            if let Err(e) = db.set_transaction_as_unmined(tx.tx_id) {
                error!(
                    target: LOG_TARGET,
                    "Error setting faux transaction to unmined: {e}"
                );
            }
            continue;
        }
        if height_or_block_changed {
            // If the mined height or block hash has changed, we need to update the transaction
            state_changed = true;
        }
        // Its safe to assume that statuses should be the same as they are all in the same transaction and they cannot
        // be different.
        let Some(output_status) = output_info_for_tx_id.statuses.first() else {
            error!(target: LOG_TARGET, "TxId {}: no output statuses", tx.tx_id);
            continue;
        };
        let mined_height = output_info_for_tx_id.mined_height.unwrap_or(0);
        let mined_in_block = output_info_for_tx_id.block_hash.unwrap_or(FixedHash::zero());
        let is_valid = tip_height >= mined_height;
        let num_confirmations = tip_height.saturating_sub(mined_height);
        let previously_confirmed = tx.status.is_confirmed() && tx.mined_height.is_some() && tx.mined_in_block.is_some();
        let must_be_confirmed = num_confirmations >= config.num_confirmations_required;
        let previously_locked = tx.status.is_locked();
        let must_be_unlocked = tip_height >= tx.lock_height;

        if height_or_block_changed ||
            !(previously_confirmed && must_be_confirmed) ||
            (previously_locked && must_be_unlocked)
        {
            let log_msg = format!(
                "Updating faux transaction: TxId({}), mined_height({mined_height}), \
                 must_be_confirmed({must_be_confirmed}), output_status({output_status}), is_valid({is_valid})",
                tx.tx_id
            );
            if must_be_confirmed {
                debug!(target: LOG_TARGET, "{log_msg}");
            } else {
                trace!(target: LOG_TARGET, "{log_msg}");
            }

            let mined_timestamp = tx
                .mined_timestamp
                .and_then(|ts| u64::try_from(ts.timestamp()).ok())
                .unwrap_or(0);
            let result = db.set_transaction_mined_height(
                tx.tx_id,
                mined_height,
                mined_in_block,
                mined_timestamp,
                must_be_confirmed,
                tx.status,
                tip_height,
            );
            if let Err(e) = result {
                error!(
                    target: LOG_TARGET,
                    "Error setting faux transaction to mined confirmed: {e}"
                );
                continue;
            }
            let transaction_event = if must_be_confirmed {
                TransactionEvent::DetectedTransactionConfirmed {
                    tx_id: tx.tx_id,
                    is_valid,
                }
            } else {
                TransactionEvent::DetectedTransactionUnconfirmed {
                    tx_id: tx.tx_id,
                    num_confirmations,
                    is_valid,
                }
            };
            let _size = event_publisher.send(Arc::new(transaction_event)).inspect_err(|e| {
                trace!(
                    target: LOG_TARGET,
                    "Error sending event, usually because there are no subscribers: {e:?}"
                );
            });
        }
    }
    if state_changed {
        let _size = event_publisher
            .send(Arc::new(TransactionEvent::TransactionValidationStateChanged {
                faux: true,
                id: OperationId::new_random(),
            }))
            .inspect_err(|e| {
                trace!(
                    target: LOG_TARGET,
                    "Error sending event, usually because there are no subscribers: {e:?}",
                );
            });
    }
}

#[cfg(test)]
mod test {
    use std::{collections::HashMap, mem::size_of, sync::Arc};

    use chacha20poly1305::{Key, KeyInit, XChaCha20Poly1305};
    use chrono::Utc;
    use futures::StreamExt;
    use rand::Rng;
    use tari_common_types::{
        payment_reference::generate_payment_reference,
        tari_address::TariAddress,
        transaction::{LegacyTransactionStatus, TransactionDirection, TxId},
        types::{FixedHash, PrivateKey},
    };
    use tari_service_framework::reply_channel;
    use tari_transaction_components::{
        MicroMinotari,
        transaction_components::{
            Transaction,
            memo_field::{MemoField, TxType},
        },
    };
    use tari_transaction_key_manager::legacy_key_manager::{MemoryKeyManager, create_new_random_key_manager};
    use tokio::sync::{Mutex, broadcast};

    use super::check_detected_transactions;
    use crate::{
        output_manager_service::{
            handle::{OutputManagerHandle, OutputManagerRequest, OutputManagerResponse},
            service::OutputInfoByTxId,
            storage::OutputStatus,
        },
        storage::sqlite_utilities::run_migration_and_create_sqlite_memory_connection,
        transaction_service::{
            config::TransactionServiceConfig,
            handle::TransactionEvent,
            storage::{
                database::TransactionDatabase,
                models::CompletedTransaction,
                sqlite_db::TransactionServiceSqliteDatabase,
            },
        },
    };

    async fn setup_faux_harness(
        info_map: Arc<Mutex<HashMap<TxId, OutputInfoByTxId>>>,
    ) -> (
        OutputManagerHandle<MemoryKeyManager>,
        TransactionDatabase<TransactionServiceSqliteDatabase>,
        broadcast::Sender<Arc<TransactionEvent>>,
        broadcast::Receiver<Arc<TransactionEvent>>,
    ) {
        let connection = run_migration_and_create_sqlite_memory_connection().unwrap();
        let mut key = [0u8; size_of::<Key>()];
        rand::rng().fill_bytes(&mut key);
        let cipher = XChaCha20Poly1305::new(Key::from_slice(&key));
        let db = TransactionDatabase::new(TransactionServiceSqliteDatabase::new(connection, cipher));
        let _km = create_new_random_key_manager().await.unwrap();

        let (oms_sender, mut oms_receiver) = reply_channel::unbounded();
        tokio::spawn(async move {
            while let Some(req_ctx) = oms_receiver.next().await {
                let (req, reply_tx) = req_ctx.split();
                if let OutputManagerRequest::GetOutputInfoByTxId(tx_id) = req {
                    let info = info_map.lock().await.get(&tx_id).cloned().unwrap_or(OutputInfoByTxId {
                        statuses: vec![OutputStatus::Unspent],
                        mined_height: None,
                        block_hash: None,
                    });
                    let _ignore = reply_tx.send(Ok(OutputManagerResponse::OutputInfoByTxId(info)));
                }
            }
        });
        let (oms_event_tx, _) = broadcast::channel(16);
        let oms_handle = OutputManagerHandle::new(oms_sender, oms_event_tx);
        let (event_tx, event_rx) = broadcast::channel(32);
        (oms_handle, db, event_tx, event_rx)
    }

    fn make_faux_tx(tx_id: TxId, status: LegacyTransactionStatus, output_hash: FixedHash) -> CompletedTransaction {
        CompletedTransaction::new_with_output_hashes(
            tx_id,
            TariAddress::default(),
            TariAddress::default(),
            MicroMinotari::from(5_000),
            MicroMinotari::zero(),
            Transaction::new(vec![], vec![], vec![], PrivateKey::default(), PrivateKey::default()),
            status,
            Utc::now(),
            TransactionDirection::Inbound,
            None,
            None,
            MemoField::new_open_from_string("faux", TxType::PaymentToOther).unwrap(),
            vec![],
            vec![output_hash],
            vec![],
            0,
        )
        .unwrap()
    }

    #[tokio::test]
    async fn same_height_reorg_updates_confirmed_faux_tx_block_hash_and_payref() {
        let tx_id = TxId::from(77u64);
        let out_hash = FixedHash::from([9u8; 32]);
        let block_a = FixedHash::from([0xAAu8; 32]);
        let block_b = FixedHash::from([0xBBu8; 32]);

        let info_map = Arc::new(Mutex::new(HashMap::new()));
        info_map.lock().await.insert(tx_id, OutputInfoByTxId {
            statuses: vec![OutputStatus::Unspent],
            mined_height: Some(100),
            block_hash: Some(block_b),
        });

        let (oms, db, event_tx, mut event_rx) = setup_faux_harness(info_map).await;
        db.insert_completed_transaction(
            tx_id,
            make_faux_tx(tx_id, LegacyTransactionStatus::OneSidedUnconfirmed, out_hash),
        )
        .unwrap();
        db.set_transaction_mined_height(
            tx_id,
            100,
            block_a,
            1_700_000_000,
            true,
            LegacyTransactionStatus::OneSidedUnconfirmed,
            105,
        )
        .unwrap();
        assert_eq!(
            db.get_completed_transaction(tx_id).unwrap().mined_in_block,
            Some(block_a)
        );

        let config = TransactionServiceConfig {
            num_confirmations_required: 3,
            ..Default::default()
        };
        check_detected_transactions(oms, db.clone(), event_tx, config, 106).await;

        let updated = db.get_completed_transaction(tx_id).unwrap();
        assert_eq!(updated.mined_in_block, Some(block_b));
        let expected_payref = generate_payment_reference(&block_b, &out_hash);
        assert_eq!(updated.calculate_received_payment_references(), vec![expected_payref]);

        let mut saw_state_changed = false;
        while let Ok(ev) = event_rx.try_recv() {
            if matches!(*ev, TransactionEvent::TransactionValidationStateChanged {
                faux: true,
                ..
            }) {
                saw_state_changed = true;
            }
        }
        assert!(saw_state_changed);
    }

    #[tokio::test]
    async fn unconfirmed_faux_tx_reports_actual_confirmation_count_and_genesis_unmine_emits_state_change() {
        let tx_unconf = TxId::from(88u64);
        let tx_genesis = TxId::from(89u64);
        let info_map = Arc::new(Mutex::new(HashMap::new()));
        info_map.lock().await.insert(tx_unconf, OutputInfoByTxId {
            statuses: vec![OutputStatus::UnspentMinedUnconfirmed],
            mined_height: Some(100),
            block_hash: Some(FixedHash::from([4u8; 32])),
        });
        info_map.lock().await.insert(tx_genesis, OutputInfoByTxId {
            statuses: vec![OutputStatus::Invalid],
            mined_height: None,
            block_hash: None,
        });

        let (oms, db, event_tx, mut event_rx) = setup_faux_harness(info_map).await;
        db.insert_completed_transaction(
            tx_unconf,
            make_faux_tx(
                tx_unconf,
                LegacyTransactionStatus::OneSidedUnconfirmed,
                FixedHash::from([5u8; 32]),
            ),
        )
        .unwrap();
        db.insert_completed_transaction(
            tx_genesis,
            make_faux_tx(
                tx_genesis,
                LegacyTransactionStatus::OneSidedUnconfirmed,
                FixedHash::from([6u8; 32]),
            ),
        )
        .unwrap();
        db.set_transaction_mined_height(
            tx_genesis,
            0,
            FixedHash::from([7u8; 32]),
            1_700_000_000,
            false,
            LegacyTransactionStatus::OneSidedUnconfirmed,
            0,
        )
        .unwrap();

        let config = TransactionServiceConfig {
            num_confirmations_required: 3,
            ..Default::default()
        };
        check_detected_transactions(oms.clone(), db.clone(), event_tx.clone(), config.clone(), 102).await;

        let mut observed_confirmations = None;
        while let Ok(ev) = event_rx.try_recv() {
            if let TransactionEvent::DetectedTransactionUnconfirmed {
                tx_id,
                num_confirmations,
                ..
            } = *ev &&
                tx_id == tx_unconf
            {
                observed_confirmations = Some(num_confirmations);
            }
        }
        assert_eq!(observed_confirmations, Some(2));

        // Now only the genesis-height (Some(0)) faux tx is checked when unmined (None): must still flag state_changed.
        db.reject_completed_transaction(
            tx_unconf,
            crate::transaction_service::storage::models::TxCancellationReason::UserCancelled,
            None,
        )
        .unwrap();
        // Re-seed tx_genesis at height 0 and unmine it on the next pass.
        db.set_transaction_mined_height(
            tx_genesis,
            0,
            FixedHash::from([7u8; 32]),
            1_700_000_000,
            false,
            LegacyTransactionStatus::OneSidedUnconfirmed,
            0,
        )
        .unwrap();
        while event_rx.try_recv().is_ok() {}

        check_detected_transactions(oms, db, event_tx, config, 5).await;
        let mut saw_genesis_state_change = false;
        while let Ok(ev) = event_rx.try_recv() {
            if matches!(*ev, TransactionEvent::TransactionValidationStateChanged {
                faux: true,
                ..
            }) {
                saw_genesis_state_change = true;
            }
        }
        assert!(saw_genesis_state_change);
    }
}
