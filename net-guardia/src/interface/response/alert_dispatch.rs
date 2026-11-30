use crate::domain::notification::alert::AlertRequest;
use crate::interface::error::Error;

pub trait AlertDispatchPort: Send + Sync {
    fn dispatch(&self, request: AlertRequest) -> Result<(), Error>;
}
