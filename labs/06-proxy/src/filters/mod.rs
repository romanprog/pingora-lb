use bytes::Bytes;
use http_body_util::Full;
use hyper::header::{CONTENT_TYPE, HeaderValue};
use hyper::{Response, StatusCode};

pub mod acme_route;
pub mod ats_route;
pub mod blacklist;
pub mod denied_paths;
pub mod pre_tls;
pub mod real_ip;
pub mod response_cache;
pub mod set_headers;
pub mod shop;

pub fn plain_error_response(status: StatusCode, body: Bytes) -> Response<Full<Bytes>> {
    let mut resp = Response::new(Full::new(body));
    *resp.status_mut() = status;
    resp.headers_mut().insert(
        CONTENT_TYPE,
        HeaderValue::from_static("text/plain; charset=utf-8"),
    );
    resp
}
