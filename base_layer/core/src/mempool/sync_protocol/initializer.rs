//  Copyright 2020, The Tari Project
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

use log::*;
use tari_comms::{
    Substream,
    connectivity::ConnectivityRequester,
    protocol::{ProtocolExtension, ProtocolExtensionContext, ProtocolExtensionError, ProtocolNotification},
};
use tari_service_framework::{ServiceInitializationError, ServiceInitializer, ServiceInitializerContext, async_trait};
use tokio::sync::mpsc;

use crate::{
    base_node::{StateMachineHandle, comms_interface::LocalNodeCommsInterface},
    mempool::{
        Mempool,
        MempoolServiceConfig,
        sync_protocol::{MEMPOOL_SYNC_PROTOCOL, MempoolSyncProtocol},
    },
};

const LOG_TARGET: &str = "c::mempool::sync_protocol";

pub struct MempoolSyncInitializer {
    config: MempoolServiceConfig,
    mempool: Mempool,
    notif_rx: Option<mpsc::Receiver<ProtocolNotification<Substream>>>,
    notif_tx: mpsc::Sender<ProtocolNotification<Substream>>,
}

impl MempoolSyncInitializer {
    pub fn new(config: MempoolServiceConfig, mempool: Mempool) -> Self {
        let (notif_tx, notif_rx) = mpsc::channel(3);
        Self {
            mempool,
            config,
            notif_tx,
            notif_rx: Some(notif_rx),
        }
    }

    pub fn get_protocol_extension(&self) -> impl ProtocolExtension + use<> {
        let notif_tx = self.notif_tx.clone();
        move |context: &mut ProtocolExtensionContext| -> Result<(), ProtocolExtensionError> {
            context.add_protocol([MEMPOOL_SYNC_PROTOCOL.clone()], &notif_tx);
            Ok(())
        }
    }
}

#[async_trait]
impl ServiceInitializer for MempoolSyncInitializer {
    async fn initialize(&mut self, context: ServiceInitializerContext) -> Result<(), ServiceInitializationError> {
        trace!(target: LOG_TARGET, "Initializing Mempool Sync Service");
        let config = self.config.clone();
        let mempool = self.mempool.clone();
        let notif_rx = self.notif_rx.take().unwrap();

        // `spawn_when_ready`, not `spawn_until_shutdown`: the latter races this whole future against
        // the shutdown signal with `future::select`, which polls the signal first and drops the
        // future without polling it again. That would cut `run()` short before it can abort and
        // join its peer protocol tasks, which is precisely the guarantee we need at shutdown. This
        // service therefore handles the signal itself, at both points where it can wait forever.
        context.spawn_when_ready(move |handles| async move {
            // `get_handle` rather than `expect_handle`: defensive only. When the stack builder
            // returns early on an initializer error it drops the ready notifier and
            // `spawn_when_ready` skips this closure entirely, so it only runs once the stack was
            // built. Should a handle still be missing, panicking here would add noise to an
            // already-failing startup rather than reporting anything new.
            let (Some(state_machine), Some(connectivity), Some(base_node)) = (
                handles.get_handle::<StateMachineHandle>(),
                handles.get_handle::<ConnectivityRequester>(),
                handles.get_handle::<LocalNodeCommsInterface>(),
            ) else {
                debug!(
                    target: LOG_TARGET,
                    "Service handles are unavailable, so the node is shutting down before it \
                     finished starting. Mempool sync protocol will not run."
                );
                return;
            };
            let shutdown_signal = handles.get_shutdown_signal();

            let mut status_watch = state_machine.get_status_info_watch();
            if !status_watch.borrow_and_update().state_info.is_synced() {
                debug!(target: LOG_TARGET, "Waiting for node to do initial sync...");
                let mut shutdown = shutdown_signal.clone();
                tokio::select! {
                    res = status_watch.wait_for(|status| status.state_info.is_synced()) => {
                        if res.is_ok() {
                            debug!(
                                target: LOG_TARGET,
                                "Initial sync is done. Starting mempool sync protocol"
                            );
                        } else {
                            debug!(
                                target: LOG_TARGET,
                                "State machine status watch closed before initial sync completed; mempool sync will \
                                 not start"
                            );
                            return;
                        }
                    },
                    _ = &mut shutdown => {
                        debug!(
                            target: LOG_TARGET,
                            "Shutdown requested before initial sync completed; mempool sync will not start"
                        );
                        return;
                    },
                }
            }
            let base_node_events = base_node.get_block_event_stream();

            MempoolSyncProtocol::new(
                config,
                notif_rx,
                mempool,
                connectivity,
                base_node_events,
                shutdown_signal,
            )
            .run()
            .await;
        });

        trace!(target: LOG_TARGET, "Mempool sync service initialized");
        Ok(())
    }
}

#[cfg(test)]
mod test {
    use std::time::Duration;

    use tari_comms::test_utils::mocks::create_connectivity_mock;
    use tari_service_framework::{StackBuilder, reply_channel};
    use tari_shutdown::Shutdown;
    use tokio::{
        sync::{broadcast, watch},
        time::{sleep, timeout},
    };

    use super::*;
    use crate::{
        base_node::state_machine_service::states::{StateInfo, StatusInfo, events_and_states::ListeningInfo},
        consensus::BaseNodeConsensusManagerBuilder,
        mempool::MempoolConfig,
        validation::mocks::MockValidator,
    };

    fn test_mempool() -> Mempool {
        let rules = BaseNodeConsensusManagerBuilder::new(tari_common::configuration::Network::LocalNet)
            .build()
            .unwrap();
        Mempool::new(MempoolConfig::default(), rules, Box::new(MockValidator::new(true)))
    }

    async fn setup_initializer() -> (
        Shutdown,
        watch::Sender<StatusInfo>,
        broadcast::Sender<std::sync::Arc<crate::base_node::comms_interface::BlockEvent>>,
    ) {
        let shutdown = Shutdown::new();
        let (state_tx, _) = broadcast::channel(10);
        let (status_tx, status_rx) = watch::channel(StatusInfo::new());
        let state_machine = StateMachineHandle::new(state_tx, status_rx, shutdown.to_signal());
        let (connectivity, _connectivity_mock) = create_connectivity_mock();
        let (req_tx, _req_rx) = reply_channel::unbounded();
        let (block_tx, _block_rx) = reply_channel::unbounded();
        let (block_event_tx, _) = broadcast::channel(10);
        let local_nci = LocalNodeCommsInterface::new(req_tx, block_tx, block_event_tx.clone());

        let sync_initializer = MempoolSyncInitializer::new(MempoolServiceConfig::default(), test_mempool());
        let _handles = StackBuilder::new(shutdown.to_signal())
            .add_initializer_fn(move |context| {
                context.register_handle(state_machine);
                context.register_handle(connectivity);
                context.register_handle(local_nci);
                Ok(())
            })
            .add_initializer(sync_initializer)
            .build()
            .await
            .unwrap();

        (shutdown, status_tx, block_event_tx)
    }

    #[tokio::test]
    async fn closed_status_watch_before_initial_sync_does_not_start_mempool_sync() {
        let (_shutdown, status_tx, block_event_tx) = setup_initializer().await;
        // Let the spawned initializer task enter its initial-sync wait
        tokio::task::yield_now().await;
        assert_eq!(block_event_tx.receiver_count(), 0);

        // Dropping the status watch sender while unsynced must NOT start MempoolSyncProtocol
        drop(status_tx);
        sleep(Duration::from_millis(50)).await;
        assert_eq!(
            block_event_tx.receiver_count(),
            0,
            "MempoolSyncProtocol must not start when status_watch closes before initial sync"
        );
    }

    #[tokio::test]
    async fn intermediate_unsynced_state_update_does_not_stall_mempool_sync_startup() {
        let mut status_info = StatusInfo::new();
        let (shutdown, status_tx, block_event_tx) = setup_initializer().await;
        tokio::task::yield_now().await;
        sleep(Duration::from_millis(10)).await;

        // Publish an intermediate unsynced state transition, then immediately complete initial sync
        status_info.state_info = StateInfo::Listening(ListeningInfo::new(false, 0, 0, false));
        status_tx.send(status_info.clone()).unwrap();
        sleep(Duration::from_millis(10)).await;

        status_info.state_info = StateInfo::Listening(ListeningInfo::new(true, 0, 0, false));
        status_tx.send(status_info).unwrap();

        let started_promptly = timeout(Duration::from_millis(500), async {
            while block_event_tx.receiver_count() == 0 {
                sleep(Duration::from_millis(5)).await;
            }
        })
        .await;
        assert!(
            started_promptly.is_ok(),
            "MempoolSyncProtocol stalled instead of starting promptly once initial sync completed"
        );
        shutdown.trigger();
    }
}
