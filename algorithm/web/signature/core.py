# -*- coding: utf-8 -*-
"""SAP 签名入口：sign_sap / sign。"""
import secrets
import time

from algorithm.web.signature.constants import SAP_VERSION
from algorithm.web.signature.encrypt import prepare_context
from algorithm.web.signature.envelope import (
    _url_with_params,
    build_ri,
    encode_envelope,
    generate_enc_dat,
)
from algorithm.web.signature.generated.payload import pack_payload
from algorithm.web.signature.profile import PROFILE
from algorithm.web.signature.sign_helper import ProbeSnapshot


def sign_sap(url,*,method='GET',body=None,profile=None,ri_seconds=None,mix_seconds=None,
             entropy22=None,seed8=None,nonce4=None,field_times_ms=None,raw_numeric=None,
             performance_times_ms=None,random_value=None,elapsed_ms=None,fresh_session=True):
    snapshot = PROFILE if profile is None else profile
    if not isinstance(snapshot,ProbeSnapshot):snapshot=ProbeSnapshot(snapshot)
    ri_seconds=int(time.time())if ri_seconds is None else int(ri_seconds)
    mix_seconds=int(time.time())if mix_seconds is None else int(mix_seconds)
    ri=build_ri(ri_seconds,entropy22)
    seed8=secrets.token_bytes(8)if seed8 is None else bytes(seed8)
    nonce4=secrets.token_bytes(4)if nonce4 is None else bytes(nonce4)
    if len(seed8)!=8 or len(nonce4)!=4:raise ValueError('Expected eight-byte seed and four-byte nonce')
    context=prepare_context(url,method,body,ri,seed8,nonce4,mix_seconds)
    fields=snapshot.field_provider(context,field_times_ms=field_times_ms,raw_numeric=raw_numeric,
                                   performance_times_ms=performance_times_ms,
                                   random_value=random_value,elapsed_ms=elapsed_ms,
                                   fresh_session=fresh_session)
    payload=pack_payload(context,fields)
    return {'x-sap-ri':ri.hex(),'x-sap-sec':encode_envelope(ri,payload,version=(2,48,1515))}


def sign(url, *, method="GET", params=None, body=None, sz_token=None, af_token=None, profile=None):
    """Return newly calculated x-sap-ri, x-sap-sec and af-ac-enc-dat.

    GET: sign(url, params=query_dict), or supply a URL that already has query.
    POST: sign(url, method="POST", params=query_dict, body=exact_string_or_bytes).
    params follows requests' dictionary/list-of-pairs query encoding, omitting
    None values. Do not add the same query in both url and params.
    Optional sz_token / af_token are existing server credentials, copied as-is.
    No files or network are used. profile optionally overrides the embedded
    measured baseline; unsupported pathnames fail rather than inventing state.
    """
    method = method.upper()
    if method == 'GET' and body is not None:
        raise ValueError('For GET put parameters in the URL and omit body')
    if sz_token is not None and (not isinstance(sz_token, str) or not sz_token or len(sz_token) >= 300):
        raise ValueError('Supply an existing server-issued SZ token shorter than 300 characters')
    if af_token is not None and (not isinstance(af_token, str) or not af_token):
        raise ValueError('Supply an existing server-issued AF token')
    headers = sign_sap(_url_with_params(url, params), method=method, body=body, profile=profile)
    headers['af-ac-enc-dat'] = generate_enc_dat()
    if sz_token is not None:
        headers['sz-token'] = sz_token
    if af_token is not None:
        headers['af-ac-enc-sz-token'] = af_token
    return headers
