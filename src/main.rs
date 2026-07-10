mod opaque;

use std::sync::Arc;

use anyhow::Context;
use opaque_ke::{RegistrationRequest, ServerRegistration};
use tracing::{debug, error, info};

use authpb::registration_service_server::{RegistrationService, RegistrationServiceServer};
use tonic::{Code, Request, Response, Status};

pub mod authpb {
    tonic::include_proto!("auth");
}

#[derive(Clone)]
struct AuthService {
    pake: Arc<opaque_ke::ServerSetup<opaque::DefaultCipherSuit>>,
}

#[tonic::async_trait]
impl RegistrationService for AuthService {
    async fn registration(
        &self,
        request: Request<authpb::RegistrationRequest>,
    ) -> Result<Response<authpb::RegistrationResponse>, Status> {
        info!(
            service = "RegistrationService",
            rpc = "Registration",
            "gRPC request"
        );
        let inner_message = request.into_inner();
        let message = &inner_message.message;

        let rq = match RegistrationRequest::deserialize(&message) {
            Ok(request) => request,
            Err(err) => {
                error!(%err, "failed deserialize client registration message");
                return Err(Status::new(
                    Code::InvalidArgument,
                    "message payload".to_string(),
                ));
            }
        };

        let res_response = match ServerRegistration::start(
            &self.pake,
            rq as RegistrationRequest<opaque::DefaultCipherSuit>,
            &inner_message.identifier,
        ) {
            Ok(response) => response,
            Err(err) => {
                error!(%err, "failed to prepare registration response");
                return Err(Status::new(Code::Internal, "".to_string()));
            }
        };

        let res = authpb::RegistrationResponse {
            message: res_response.message.serialize().to_vec(),
        };

        Ok(Response::new(res))
    }
}

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    tracing_subscriber::fmt::init();
    debug!("Started main function");

    let opaque_srv = opaque::setup_server()
        .await
        .with_context(|| "error generating opaque_secrets")?;

    let auth_service = AuthService {
        pake: Arc::new(opaque_srv),
    };

    tonic::transport::Server::builder()
        .add_service(RegistrationServiceServer::new(auth_service))
        .serve("0.0.0.0:50051".parse()?)
        .await?;
    Ok(())
}
