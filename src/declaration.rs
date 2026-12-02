//! This technology's declaration: the transport guide's "The declaration",
//! `module/core/capability/transport/doc/adding-a-transport.md`.

use xcore::settings::{Applies, Kind, Presence, Setting, Settings};

/// Every setting a Location takes beyond its address, the Blob service
/// endpoint, `https://<account>.blob.core.windows.net`. The account key is
/// the Location's `secret`, a password secret the Administration Database
/// keeps, never a setting. A Send Location's `name` is the capability's
/// pattern (`transport::file_name::PATTERN`).
pub const SETTINGS: &Settings = &Settings {
    technology: env!("CARGO_PKG_NAME"),
    settings: &[
        Setting {
            name: "account",
            kind: Kind::Text,
            presence: Presence::Required,
            meaning: "The storage account requests are signed as.",
            applies: Applies::Both,
        },
        Setting {
            name: "container",
            kind: Kind::Text,
            presence: Presence::Required,
            meaning: "The container blobs are taken from, and put in when a send target \
                      names none.",
            applies: Applies::Both,
        },
        Setting {
            name: "prefix",
            kind: Kind::Text,
            presence: Presence::Optional,
            meaning: "The name prefix a Receive Location takes blobs under and a Send \
                      Location puts each under, in/; the whole container when left out.",
            applies: Applies::Both,
        },
        transport::file_name::PATTERN,
        transport::configured::timeout(
            Applies::Both,
            None,
            "How long an endpoint that stops answering is waited on; unbounded \
             when left out.",
        ),
    ],
};

/// This technology's schemes, as [`transport::Configured::SCHEMES`] defines
/// them.
pub const SCHEMES: &[&str] = &["azure-blob"];
