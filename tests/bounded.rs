//! A Message many times a chunk's size is stored by a Put Blob written as
//! it is read, signed by its length before its first byte: it arrives
//! whole and in order, and what the send held stays a few pieces of it,
//! whatever its length (open problem 38, 2026-12-02; the runtime's byte
//! budget charges a send that streams six chunks, not the Message).
//!
//! One test in a program of its own: the allocator's count is the whole
//! process's, so nothing runs beside it.

use std::sync::Arc;

use transport::loopback::LOOPBACK_TIMEOUT;
use transport::made::Made;
use transport::secured::Kept;
use transport::{Configured, Transport};
use xmip_core_transport_azure_blob::AzureBlobTransport;

#[global_allocator]
static HELD: xcore::held::Counted = xcore::held::Counted;

/// The Message stored: 16 MiB.
const LENGTH: u64 = 16 * 1024 * 1024;

/// What the send, its connection and the far end may hold together,
/// however long the Message: a few pieces and their buffers.
const BOUND: usize = 1024 * 1024;

#[test]
fn a_message_far_larger_than_a_chunk_is_put_as_it_is_read_in_bounded_memory() {
    // The account key, presented by the capability's stand-in: what signs
    // is its mechanism's module's (ADR-0068).
    let kept = Arc::new(Kept::default());
    kept.set("partner-x.blob", xcore::SecretKind::Password, "c2VjcmV0");
    let presenting = kept.presenting_in("partner-x.blob", azure::signing::SHARED_KEY);
    let sent = http::fixture::sent(LENGTH, |address, outgoing| {
        let transport = AzureBlobTransport::new(format!("http://{address}"), "acct", "orders")
            .timing_out_after(LOOPBACK_TIMEOUT)
            .presenting(presenting)?;
        assert!(!transport.sending().gathered(), "{:?}", transport.sending());
        transport.send_from("in/large.edi", outgoing)
    });
    println!(
        "azure-blob: {LENGTH} bytes put, {} bytes held at most",
        sent.held
    );
    let drained = &sent.drained;
    assert_eq!(
        (
            drained.request.method.as_str(),
            drained.request.path.as_str()
        ),
        ("PUT", "/orders/in/large.edi")
    );
    assert!(
        drained.request.header_value("authorization").is_some(),
        "signed before its first byte"
    );
    assert_eq!(
        (drained.length, drained.digest),
        Made::digest(LENGTH),
        "whole and in order"
    );
    assert_eq!(sent.opens, 1, "read once");
    assert!(
        sent.held < BOUND,
        "{} bytes held while {LENGTH} were sent",
        sent.held
    );
}
