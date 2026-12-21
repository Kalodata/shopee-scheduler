# -*- coding: utf-8 -*-
"""把请求 URL/body/RI 规范化为 payload 上下文。"""
from algorithm.ciphers.primitives import utf8
from algorithm.web.signature.constants import CIPHER_MATERIAL, VERSION_WORD
from algorithm.web.signature.envelope import request_parts
from algorithm.web.signature.runtime import UNDEFINED


def prepare_context(url,method,body,ri,seed8,nonce4,mix_seconds):
    parsed,path,path_query,data=request_parts(url,method,body)
    normalized=bytes(v or(i+1+VERSION_WORD%240)for i,v in enumerate(nonce4))
    seconds=(int(mix_seconds)&0xffffffff).to_bytes(4,'little')
    mixed=bytearray(x for a,b in zip(seconds,normalized)for x in(a^b,b))
    timestamp=int.from_bytes(ri[:4],'little')
    username=parsed.username or'';password=parsed.password or''
    host=parsed.netloc.rsplit('@',1)[-1]
    parsed_url={'slashes':True,'protocol':parsed.scheme+':','hash':'#'+parsed.fragment if parsed.fragment else'',
                'query':'?'+parsed.query if parsed.query else'','pathname':path,
                'auth':username+(':'+password if password else''),'host':host,
                'port':str(parsed.port)if parsed.port is not None else'','hostname':parsed.hostname,
                'password':password,'username':username,'origin':parsed.scheme+'://'+host,'href':url}
    meta={'VYR':ri.hex(),'VLE':ri[4],'VLU':bytearray(ri[:4]),'VL4':bytearray(ri[14:]),
          'timestamp':timestamp,'randomBytesHex':ri[4:].hex(),'encodeVersion':18,'supportCors':1}
    return {'VMz':{'VLt':url,'VLZ':url,'VMu':path,'VL9':path_query,
                   'VOW':parsed_url,
                   'VZk':UNDEFINED if data is None else bytearray(data)},
            'ViQ':{'VYV':meta,'ViH':timestamp,'VLG':ri[4]},
            'VOI':{'VOc':bytearray(seed8),'VL3':bytearray(seed8[4:]),'VOb':mixed,'VEy':bytearray(mixed),
                   'VEH':mixed[0],'VEj':int.from_bytes(seed8[:2],'little'),'VEF':int.from_bytes(seed8[:4],'little'),
                   'Vir':bytearray(utf8(path_query)+seed8[4:]),'VEz':bytearray(CIPHER_MATERIAL),
                   'VL5':ri[14]%255+1},'VMe':{},'VEx':{}}
