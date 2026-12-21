use crate::{
    config::{BackendSettings, KnownBackend},
    logging::LogReloadHandle,
    proxy::ProxyRuntime,
    rpc::fr_gouv_portail_control::{
        BackendListItem, ControlError, DynamicBackendSpec, Event, GetCurrentBackendOutput,
        ListBackendsOutput,
    },
};
use std::{collections::HashSet, pin::Pin, sync::Arc};
use tokio::net::UnixListener;
use tokio_stream::{
    StreamExt,
    wrappers::{BroadcastStream, errors::BroadcastStreamRecvError::Lagged},
};
use tracing::{debug, info, level_filters::LevelFilter, warn};
use tracing_subscriber::EnvFilter;
use zlink::{
    Reply, Server,
    connection::{PeerInfo, Socket, socket::FetchPeerCredentials},
    interface,
};

pub mod fr_gouv_portail_control;

fn resolve_numeric_groups_to_names(gids: Vec<zlink::connection::Gid>) -> HashSet<String> {
    let mut result = HashSet::new();

    for gid in gids {
        if let Ok(Some(group)) =
            nix::unistd::Group::from_gid(nix::unistd::Gid::from_raw(gid.as_raw()))
        {
            result.insert(group.name);
        }
    }

    result
}

pub struct Control {
    rt: Arc<ProxyRuntime>,
    log_reload_handle: LogReloadHandle,
}

impl Control {
    pub fn new(rt: Arc<ProxyRuntime>, log_reload_handle: LogReloadHandle) -> Self {
        Self {
            rt,
            log_reload_handle,
        }
    }
}

impl Control {
    async fn check_authorization<S, I, T>(
        &self,
        peer_info: &mut PeerInfo<'_, S>,
        authorized_groups: I,
    ) -> Result<(), ControlError>
    where
        S: Socket,
        S::ReadHalf: FetchPeerCredentials,
        I: IntoIterator<Item = T>,
        T: AsRef<str>,
    {
        let creds = peer_info
            .credentials()
            .await
            .map_err(|_| ControlError::PermissionDenied)?;

        let mut groups: Vec<zlink::connection::Gid> = creds.unix_supplementary_group_ids().to_vec();
        groups.push(creds.unix_primary_group_id());

        let groups = resolve_numeric_groups_to_names(groups);
        let authorized_groups = authorized_groups
            .into_iter()
            .map(|s| s.as_ref().to_owned())
            .collect::<Vec<String>>();

        // TODO: resolve numeric UIDs into usernames proper for better logs.

        if creds.unix_user_id().as_raw() == 0
            || authorized_groups
                .iter()
                .any(|trusted| groups.contains(trusted))
        {
            info!(user = %creds.unix_user_id().as_raw(), subsystem = "rpc", "Privileged RPC allowed");
            Ok(())
        } else {
            warn!(
                user = %creds.unix_user_id().as_raw(),
                groups = ?groups,
                authorized_groups = ?authorized_groups,
                subsystem = "rpc",
                "Privileged RPC call attempt refused",
            );

            Err(ControlError::PermissionDenied)
        }
    }
}

#[interface("fr.gouv.portail.Control")]
impl<Sock> Control
where
    Sock::ReadHalf: FetchPeerCredentials,
{
    #[tracing::instrument(skip_all, fields(subsystem = "rpc", backend_id = %backend_id))]
    async fn set_default_backend(
        &mut self,
        backend_id: Option<&str>,
        #[zlink(peer_info)] mut peer_info: PeerInfo<'_, Sock>,
    ) -> Result<(), ControlError> {
        self.check_authorization(&mut peer_info, self.rt.settings.rpc.trusted_groups.iter())
            .await?;

        let mut state = self.rt.state.write().await;

        if let Some(backend_id) = backend_id {
            if !state.backends.contains_key(backend_id) {
                info!(target_backend = %backend_id, "Backend not found in state");
                return Err(ControlError::BackendNotFound {
                    provided_backend: backend_id.to_string(),
                    available_backends: state.backends.keys().cloned().collect(),
                });
            }

            info!(previous_backend = ?state.default_backend, new_backend = %backend_id, "Default backend changed");
            state.default_backend = Some(backend_id.to_owned());
        } else {
            info!(previous_backend = ?state.default_backend, "Default backend unset");
            state.default_backend = None;
        }

        Ok(())
    }

    #[tracing::instrument(skip_all, fields(subsystem = "rpc", level = %level))]
    async fn set_log_level(
        &mut self,
        level: &str,
        #[zlink(peer_info)] mut peer_info: PeerInfo<'_, Sock>,
    ) -> Result<(), ControlError> {
        self.check_authorization(&mut peer_info, self.rt.settings.rpc.admin_groups.iter())
            .await?;

        let new_filter = EnvFilter::builder()
            .with_default_directive(LevelFilter::INFO.into())
            .parse(level)
            .map_err(|e| ControlError::InvalidLogLevel {
                reason: e.to_string(),
            })?;

        info!(
            new_level = %level,
            "Reloading global log levels"
        );

        self.log_reload_handle
            .reload(new_filter)
            .map_err(|e| ControlError::InvalidLogLevel {
                reason: e.to_string(),
            })?;

        info!("Global log level reloaded successfully");
        Ok(())
    }

    #[tracing::instrument(skip_all, fields(subsystem = "rpc", backend_id = %backend_id, backend_spec = %backend_spec))]
    async fn update_dynamic_backend(
        &mut self,
        backend_id: &str,
        backend_spec: DynamicBackendSpec,
        #[zlink(peer_info)] mut peer_info: PeerInfo<'_, Sock>,
    ) -> Result<(), ControlError> {
        self.check_authorization(&mut peer_info, self.rt.settings.rpc.admin_groups.iter())
            .await?;

        // This is not a dynamic backend, let's bail out.
        if matches!(
            self.rt.settings.backends.get(backend_id),
            Some(BackendSettings::KnownBackend(_))
        ) {
            warn!(
                backend_target = %backend_id,
                "Attempt to change a non-dynamic backend, rejected"
            );
            return Err(ControlError::ImmutableBackend);
        }

        let mut state = self.rt.state.write().await;
        let new_backend: KnownBackend = backend_spec.try_into()?;

        match state.backends.get_mut(backend_id) {
            Some(backend) => {
                info!(
                    changed_backend = %backend_id,
                    old_spec = ?*backend,
                    new_spec = ?new_backend,
                    "Dynamic backend specification changed"
                );

                *backend = BackendSettings::KnownBackend(new_backend);

                Ok(())
            }
            None => {
                info!(
                    target_backend = %backend_id,
                    "Backend not found"
                );
                Err(ControlError::BackendNotFound {
                    provided_backend: backend_id.to_string(),
                    available_backends: state.backends.keys().cloned().collect(),
                })
            }
        }
    }

    #[tracing::instrument(skip_all, fields(subsystem = "rpc"))]
    async fn get_current_backend(&mut self) -> GetCurrentBackendOutput {
        debug!("Current backend read");
        GetCurrentBackendOutput {
            backend_id: self
                .rt
                .state
                .read()
                .await
                .default_backend
                .clone()
                .unwrap_or("<none>".to_string()),
        }
    }

    #[tracing::instrument(skip_all, fields(subsystem = "rpc"))]
    async fn list_backends(&mut self) -> ListBackendsOutput {
        let cur_backend = self.rt.state.read().await.default_backend.clone();
        let backends = &self.rt.state.read().await.backends;
        debug!("Backend list read");
        ListBackendsOutput {
            backends: backends
                .iter()
                .map(|(backend_id, backend)| {
                    let current = cur_backend
                        .as_ref()
                        .map(|cur_backend_id| *cur_backend_id == *backend_id)
                        .unwrap_or(false);
                    let id = backend_id.to_owned();

                    match backend {
                        BackendSettings::UnresolvedBackend => BackendListItem {
                            id,
                            current,
                            dynamic: true,
                            spec: None,
                        },
                        BackendSettings::KnownBackend(known) => BackendListItem {
                            id,
                            current,
                            dynamic: matches!(
                                self.rt.settings.backends.get(backend_id.as_str()).unwrap_or_else(|| panic!("Broken invariant: backend {backend_id} exists in state but not in settings")),
                                BackendSettings::UnresolvedBackend
                            ),
                            spec: Some(known.clone().into()),
                        },
                    }
                })
                .collect(),
        }
    }

    #[tracing::instrument(skip_all, fields(subsystem = "rpc"))]
    #[zlink(more)]
    async fn subscribe_events(
        &mut self,
        more: bool,
        filter_event_types_bitmap: i64,
        #[zlink(peer_info)] mut peer_info: PeerInfo<'_, Sock>,
    ) -> impl futures_util::Stream<Item = Result<Reply<Event>, ControlError>> {
        let auth_result = self
            .check_authorization(&mut peer_info, self.rt.settings.rpc.trusted_groups.iter())
            .await;

        let rx = self.rt.event_bus.subscribe();

        let base = BroadcastStream::new(rx).filter_map(move |result| {
            let event = match result {
                Ok(ev) => ev,
                Err(Lagged(n)) => {
                    warn!(
                        skipped = n,
                        subsystem = "rpc",
                        "Event subscriber lagged, skipped events"
                    );
                    return None;
                }
            };

            Some(Ok(event_reply(event, filter_event_types_bitmap)?))
        });

        // Type erasure is required here because we have two different streams in the match arms.
        let boxed_stream: Pin<
            Box<dyn futures_util::Stream<Item = Result<Reply<Event>, ControlError>>>,
        > = match auth_result {
            Ok(()) if more => Box::pin(base),
            Ok(()) => Box::pin(tokio_stream::once(Err(ControlError::OnlyStreaming))),
            Err(e) => Box::pin(tokio_stream::once(Err(e))),
        };

        boxed_stream
    }
}

fn event_reply(event: Event, filter_event_types_bitmap: i64) -> Option<Reply<Event>> {
    if (event.event_type & filter_event_types_bitmap) == 0 {
        return None;
    }

    Some(Reply::new(Some(event)).set_continues(Some(true)))
}

#[derive(zlink::Service)]
#[zlink(
    vendor = "gouv",
    product = env!("CARGO_PKG_NAME"),
    version = env!("CARGO_PKG_VERSION"),
    url = env!("CARGO_PKG_HOMEPAGE"),
)]
struct ControlService(Control);

/// Spawn a Varlink server to control the proxy server.
pub async fn start(
    rt: Arc<ProxyRuntime>,
    listener: UnixListener,
    log_reload_handle: LogReloadHandle,
) -> anyhow::Result<()> {
    let server: Server<zlink::tokio::unix::Listener, _> = Server::new(
        listener.into(),
        ControlService(Control::new(rt.clone(), log_reload_handle)),
    );

    info!("started Varlink service");
    Ok(server.run().await?)
}
