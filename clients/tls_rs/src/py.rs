use pyo3::{exceptions::PyRuntimeError, exceptions::PyValueError, prelude::*, types::PyBytes};

use crate::{
    client::{ClientConfig, ShopeeTlsClient, TlsResponse},
    profiles::TlsProfile,
};

#[pyclass(name = "RustResponse", frozen)]
pub struct PyTlsResponse {
    #[pyo3(get)]
    status_code: u16,
    #[pyo3(get)]
    url: String,
    #[pyo3(get)]
    http_version: String,
    #[pyo3(get)]
    headers: Vec<(String, String)>,
    #[pyo3(get)]
    remote_addr: Option<String>,
    #[pyo3(get)]
    peer_cert_len: Option<usize>,
    #[pyo3(get)]
    elapsed_ms: f64,
    content_bytes: Vec<u8>,
}

impl From<TlsResponse> for PyTlsResponse {
    fn from(r: TlsResponse) -> Self {
        Self {
            status_code: r.status_code,
            url: r.url,
            http_version: r.http_version,
            headers: r.headers,
            remote_addr: r.remote_addr,
            peer_cert_len: r.peer_cert_len,
            elapsed_ms: r.elapsed_ms,
            content_bytes: r.content,
        }
    }
}

#[pymethods]
impl PyTlsResponse {
    #[getter]
    fn content<'py>(&self, py: Python<'py>) -> Bound<'py, PyBytes> {
        PyBytes::new(py, &self.content_bytes)
    }

    #[getter]
    fn text(&self) -> String {
        String::from_utf8_lossy(&self.content_bytes).into_owned()
    }
}

#[pyclass(name = "RustSession", frozen)]
pub struct PyTlsSession {
    inner: ShopeeTlsClient,
}

#[pymethods]
impl PyTlsSession {
    #[new]
    #[pyo3(signature = (
        profile = "cronet_102_perm",
        proxy = None,
        verify = true,
        ca_pem = None,
        http2 = None,
        timeout = 15.0,
        connect_timeout = 10.0,
        pool_max_idle_per_host = 8,
        session_cache_capacity = 64,
        interface = None,
        dns_overrides = None,
        permute_extensions = None
    ))]
    #[allow(clippy::too_many_arguments)]
    fn new(
        profile: &str,
        proxy: Option<String>,
        verify: bool,
        ca_pem: Option<Vec<u8>>,
        http2: Option<bool>,
        timeout: f64,
        connect_timeout: f64,
        pool_max_idle_per_host: usize,
        session_cache_capacity: usize,
        interface: Option<String>,
        dns_overrides: Option<Vec<(String, String)>>,
        permute_extensions: Option<bool>,
    ) -> PyResult<Self> {
        let parsed_profile = TlsProfile::from_name(profile).map_err(PyValueError::new_err)?;
        let cfg = ClientConfig {
            profile: parsed_profile,
            proxy,
            interface,
            dns_overrides: dns_overrides.unwrap_or_default(),
            verify,
            ca_pem,
            http2,
            permute_extensions,
            timeout_secs: timeout,
            connect_timeout_secs: connect_timeout,
            pool_max_idle_per_host,
            session_cache_capacity,
            ..Default::default()
        };
        let inner = ShopeeTlsClient::new(cfg).map_err(PyRuntimeError::new_err)?;
        Ok(Self { inner })
    }

    #[getter]
    fn profile(&self) -> &'static str {
        self.inner.profile_name()
    }

    #[pyo3(signature = (method, url, headers = None, body = None, timeout = None))]
    fn request(
        &self,
        py: Python<'_>,
        method: &str,
        url: &str,
        headers: Option<Vec<(String, String)>>,
        body: Option<Vec<u8>>,
        timeout: Option<f64>,
    ) -> PyResult<PyTlsResponse> {
        let hdrs = headers.unwrap_or_default();
        let res = py
            .detach(|| {
                self.inner
                    .request(method, url, &hdrs, body.as_deref(), timeout)
            })
            .map_err(PyRuntimeError::new_err)?;
        Ok(res.into())
    }
}

#[pyfunction]
fn available_profiles() -> Vec<&'static str> {
    TlsProfile::all_names().to_vec()
}

#[pymodule]
fn shopee_tls_rs(m: &Bound<'_, PyModule>) -> PyResult<()> {
    m.add_class::<PyTlsSession>()?;
    m.add_class::<PyTlsResponse>()?;
    m.add_function(wrap_pyfunction!(available_profiles, m)?)?;
    Ok(())
}
