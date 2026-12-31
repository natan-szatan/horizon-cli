use serde::{Deserialize, Serialize};
use std::fmt;
use std::str::FromStr;
use uuid::Uuid;

macro_rules! id_type {
    ($name:ident) => {
        #[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
        #[serde(transparent)]
        pub struct $name(pub String);

        impl $name {
            pub fn new() -> Self {
                Self(Uuid::new_v4().to_string())
            }
            pub fn as_str(&self) -> &str {
                &self.0
            }
            pub fn short(&self) -> String {
                let s = &self.0;
                if s.len() > 8 {
                    s[..8].to_string()
                } else {
                    s.clone()
                }
            }
        }

        impl Default for $name {
            fn default() -> Self {
                Self::new()
            }
        }

        impl fmt::Display for $name {
            fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str(&self.0)
            }
        }

        impl FromStr for $name {
            type Err = crate::error::HorizonError;
            fn from_str(s: &str) -> Result<Self, Self::Err> {
                let parsed = Uuid::parse_str(s).map_err(|_| {
                    crate::error::HorizonError::InvalidInput(format!(
                        "invalid {} identifier: {s}",
                        stringify!($name)
                    ))
                })?;
                Ok(Self(parsed.to_string()))
            }
        }
    };
}

id_type!(InstanceId);
id_type!(StoreId);
id_type!(SessionId);
id_type!(ModItemId);
id_type!(ContentItemId);
