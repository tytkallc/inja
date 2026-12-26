use thiserror::Error;

pub type Result<T> = std::result::Result<T, InjaError>;

#[derive(Error, Debug)]
pub enum InjaError {
    #[error(transparent)]
    Windows(#[from] windows::core::Error),
    #[error(transparent)]
    Goblin(#[from] goblin::error::Error),
    #[error(transparent)]
    Reqwest(#[from] reqwest::Error),
    #[error(transparent)]
    Nul(#[from] std::ffi::NulError),
    #[error(transparent)]
    Io(#[from] std::io::Error),
    #[error(transparent)]
    TryFromSlice(#[from] std::array::TryFromSliceError),
    #[error(transparent)]
    Utf8(#[from] std::str::Utf8Error),

    #[error("Couldn't convert path to &str")]
    PathToStr,

    #[error("Error encountered: {0}")]
    Other(String),
}

impl From<&str> for InjaError {
    fn from(value: &str) -> Self {
        Self::Other(value.to_string())
    }
}

impl From<String> for InjaError {
    fn from(value: String) -> Self {
        Self::Other(value)
    }
}
