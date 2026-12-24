use crate::config::ServerConfig;
use cp_app::ControlPlaneApp;
use cp_worker::WorkerRunner;
use std::sync::Arc;

pub struct AppState {
    pub app: Arc<ControlPlaneApp>,
    pub worker: Arc<WorkerRunner>,
    pub internal_service_key: String,
    pub env_label: String,
    pub config: ServerConfig,
}
