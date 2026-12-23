# -*- coding: utf-8 -*-
"""SAP 明文逐字段取值：ProbeSnapshot 提供 payload 运行时的字段回调。"""
import copy
import math
import secrets
import time

from algorithm.ciphers.jenkins import jenkins32
from algorithm.ciphers.murmur import murmur128_fold32
from algorithm.ciphers.xxhash import xxhash32, xxhash64
from algorithm.web.signature.constants import (
    DATE_SUFFIX,
    DEBUG_TIME_MODULUS,
    SDK_SHA256,
    SELF_CHECK_SOURCE,
    VERSION_WORD,
)
from algorithm.web.signature.envelope import encode_metrics
from algorithm.web.signature.generated.fields import FIELD_ENCODERS
from algorithm.web.signature.runtime import UNDEFINED, utf8


class ProbeSnapshot:
    def __init__(self,data):
        if data['sdk_version']!='2.48.1515'or data['sdk_sha256']!=SDK_SHA256:
            raise ValueError('Probe schema/source must match pinned SAP 1515')
        self.data=copy.deepcopy(data)

    def field_provider(self,context,*,field_times_ms=None,raw_numeric=None,
                       performance_times_ms=None,random_value=None,elapsed_ms=None,fresh_session=False):
        profile=self.data
        state=copy.deepcopy(profile['runtime_state'])
        route=context['VMz']['VMu']
        if route not in state[24]or route not in state[45]:
            raise ValueError('Snapshot lacks initialized SDK state for this pathname')
        metrics=state[24][route]
        started=time.perf_counter()
        reference=profile['clock_reference']
        perf_base=reference['performance_ms']+(time.time()*1000-reference['wall_ms'])
        session_wall_ms=int(time.time()*1000)
        telemetry=profile['vm_telemetry']
        debug_metrics=list(telemetry['template'])
        virtual_counter=telemetry['virtual_counter']
        module_ms=session_wall_ms if fresh_session else telemetry['module_init_ms']
        session_v=module_ms%DEBUG_TIME_MODULUS
        debug_metrics[0]=module_ms
        debug_metrics[21]=virtual_counter^16^session_v
        debug_metrics[22]=telemetry['clock_delta_ms']^((session_v+virtual_counter)%301)
        if fresh_session:
            # A newly instantiated SDK sets these timing anchors before its
            # first request. Retaining old epochs with new Date/RI values makes
            # the VM's integrity telemetry inconsistent, even with valid crypto.
            state[3]=perf_base
            metrics['VLp']=perf_base
        fields_clock=field_times_ms or{}
        perf_clock=performance_times_ms or{}
        raw_overrides=raw_numeric or{}
        def wall(pc):return int(fields_clock[pc])if pc in fields_clock else int(time.time()*1000)
        def perf(pc):return float(perf_clock[pc])if pc in perf_clock else perf_base+(time.perf_counter()-started)*1000
        def body_bytes():
            value=context['VMz']['VZk']
            return None if value is UNDEFINED else value
        def numeric(pc):
            if pc in raw_overrides:return raw_overrides[pc]
            if pc==56613:return metrics['VYZ']
            if pc==60531:return xxhash32(utf8(context['ViQ']['VYV']['VYR']))
            if pc==62491:return xxhash32(utf8(SELF_CHECK_SOURCE))
            if pc==68965:return state[21]-state[31].get(route,0)
            if pc==72856:return metrics['Vi9']
            if pc==72971:return jenkins32(context['VOI']['VOb'])
            if pc==73487:return profile['performance_entries']-metrics['Viq']
            if pc==73611:return secrets.randbelow(1_000_000_000)if random_value is None else int(random_value)
            if pc==74769:return metrics['VYD']
            if pc==74888:return math.floor(perf(pc)*10)
            if pc==75135:return min(len(body_bytes()),8192)if body_bytes()is not None else 0
            if pc==78864:return math.floor((time.perf_counter()-started)*1000 if elapsed_ms is None else elapsed_ms)
            if pc==80086:return context['ViQ']['ViH']-state[11]-state[45][route]+170
            if pc==82047:return VERSION_WORD
            if pc==82979:return int(state[17]+perf(pc)-state[48]-wall(pc))if state[17]>0 else 0
            return profile['probe_inputs'][str(pc)]
        def field(pc):
            if pc in FIELD_ENCODERS:return FIELD_ENCODERS[pc](int(numeric(pc)),context)
            if pc==56049:return (str(wall(pc))if state[4]else'')+DATE_SUFFIX
            if pc==56351:
                value=body_bytes()
                return bytearray()if value is None else bytearray(xxhash64(bytes(value[:8192])).to_bytes(8,'little'))
            if pc==59938:return format(murmur128_fold32(context['VOI']['Vir']),'x')
            if pc==62912:return bytearray((wall(pc)&((1<<64)-1)).to_bytes(8,'little'))
            if pc==71120:return format(jenkins32(context['VOI']['Vir']),'x')
            if pc==71365:return 60*metrics['Vi9']/max(60,math.floor((perf(pc)-state[3])/1000))
            if pc==74101:return str(wall(pc))
            if pc==77160:return 60*metrics['VLf']/max(60,math.floor((perf(pc)-metrics['VLp'])/1000))
            if pc==80949:return bytearray(context['VOI']['VOc'])
            if pc==81922:return bytearray(context['VOI']['VOb'])
            if pc==83910:
                if fresh_session:
                    debug_metrics[22]=(wall(pc)-session_wall_ms)^((session_v+virtual_counter)%301)
                return encode_metrics(debug_metrics)
            return copy.deepcopy(profile['plain_inputs'][str(pc)])
        return field
