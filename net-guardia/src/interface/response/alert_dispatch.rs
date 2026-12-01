use crate::common::error::Error;
use crate::domain::notification::alert::AlertRequest;

pub trait AlertDispatchPort: Send + Sync {
    fn dispatch(&self, request: AlertRequest) -> Result<(), Error>;
}
