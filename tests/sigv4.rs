use hyper::{HeaderMap, Method};
use runvault::r2::{Signing, target};
use time::OffsetDateTime;

#[test]
fn conditional_put_matches_reference_gateway() {
    let signer = Signing {
        host: "fixture.storage.test",
        access: "fixture-key",
        secret: "synthetic-key-for-r2",
        now: OffsetDateTime::from_unix_timestamp(1700000000).unwrap(),
    };
    let mut headers = HeaderMap::new();
    headers.insert("if-none-match", "*".parse().unwrap());
    headers.insert("x-amz-meta-sha256", "abc".parse().unwrap());
    headers.insert(
        "proxy-authorization",
        "Basic must-not-leak".parse().unwrap(),
    );
    let fields = signer
        .sign(
            &Method::PUT,
            "/test-bucket/runs/test.json",
            "",
            &headers,
            b"test payload",
        )
        .unwrap();
    // Independently computed with the existing Python SigV4 implementation.
    assert!(
        fields["authorization"].ends_with(
            "Signature=1a95442a8861d41e56c2d50fb108995ca4364ee57ac881a49d1a77ed54ed7c57"
        )
    );
    assert!(!fields.contains_key("proxy-authorization"));
}
#[test]
fn bucket_confusion_and_admin_operations_fail_closed() {
    let mut headers = HeaderMap::new();
    for path in [
        "/other/key",
        "/test-bucket/../key",
        "/test-bucket/%2e%2e/key",
        "/test-bucket/key%2fother",
        "/test-bucket/",
    ] {
        assert!(target(&Method::PUT, path, "", &headers, "test-bucket").is_err());
    }
    for query in [
        "policy",
        "lifecycle",
        "acl",
        "prefix=a&prefix=b",
        "X-Amz-Signature=x",
    ] {
        assert!(target(&Method::GET, "/test-bucket", query, &headers, "test-bucket").is_err());
    }
    headers.insert("x-amz-copy-source", "another/key".parse().unwrap());
    assert!(
        target(
            &Method::PUT,
            "/test-bucket/key",
            "",
            &headers,
            "test-bucket"
        )
        .is_err()
    );
    headers.insert("x-amz-copy-source", "test-bucket/another".parse().unwrap());
    assert!(
        target(
            &Method::PUT,
            "/test-bucket/key",
            "",
            &headers,
            "test-bucket"
        )
        .is_ok()
    );
}
