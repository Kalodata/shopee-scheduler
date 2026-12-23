# -*- coding: utf-8 -*-
"""生成的 SAP 字段编码器（勿手改）。"""
from algorithm.ciphers.primitives import affine_encode, gray_encode
from algorithm.web.signature.runtime import _binary, _get, _unary, rol8, ror8, ror32


def field_55976(raw_input, context):
    return ror32(_binary("^", _binary("&", _binary("+", affine_encode(raw_input, 32, _unary("-", 567744641), _unary("-", 214331770)), 223), _unary("-", 1)), 95533008), _binary("+", 10, _get(_get(_get(context, "VOI"), "VOb"), 2)))


def field_56518(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 1241697675), 220163152), 241), 255), 120)


def field_56613(raw_input, context):
    return _binary("^", _unary("-", 640391009), _binary("&", _binary("+", affine_encode(raw_input, 32, _unary("-", 1444020515), 501252949), 251), _unary("-", 1)))


def field_56717(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 32, 593084729, 707318071), 239), _unary("-", 1)), 669512162)


def field_56813(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, 1569278407, 2034109179), 217), 255), 104)


def field_56912(raw_input, context):
    return _binary("^", _unary("-", 494530018), _binary("&", _binary("+", affine_encode(raw_input, 32, _unary("-", 737183847), _unary("-", 429721424)), 217), _unary("-", 1)))


def field_57013(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, 1636356253, _unary("-", 1134889438)), 238), 255), 2)


def field_57101(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 32, 1859497625, 1773875732), 239), _unary("-", 1)), 469914041)


def field_57197(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 857409433), _unary("-", 1226201397)), 255), 255), 167)


def field_57296(raw_input, context):
    return _binary("^", 28, _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 1810393523), 928936001), 271), 255))


def field_57392(raw_input, context):
    return _binary("^", 33303, _binary("&", _binary("+", affine_encode(raw_input, 16, 92366433, 2131794180), 217), 65535))


def field_57488(raw_input, context):
    return _binary("^", 239, _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 664799563), _unary("-", 1998015574)), 231), 255))


def field_57591(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, 2010730191, 364221093), 232), 255), 202)


def field_57678(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, 853702911, _unary("-", 924562181)), 235), 255), 152)


def field_57773(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 2128774637), 190039338), 221), 255), 178)


def field_57876(raw_input, context):
    return _binary("^", _unary("-", 1416344668), _binary("&", _binary("+", affine_encode(raw_input, 32, 1609011567, _unary("-", 873941114)), 252), _unary("-", 1)))


def field_57972(raw_input, context):
    return _binary("^", 5291, _binary("&", _binary("+", affine_encode(raw_input, 16, 2078995483, _unary("-", 1661202157)), 255), 65535))


def field_58068(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 16, _unary("-", 1054249483), 672568114), 221), 65535), 51316)


def field_58156(raw_input, context):
    return _binary("^", _binary("&", _binary("+", gray_encode(affine_encode(raw_input, 8, 1841710993, 650324700), 8), 239), 255), 63)


def field_58259(raw_input, context):
    return _binary("^", 57, _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 249632319), 1077980231), 245), 255))


def field_58346(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 1377011283), _unary("-", 278863137)), 274), 255), 235)


def field_58449(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 32, 394828415, 808556595), 248), _unary("-", 1)), 134224617)


def field_58545(raw_input, context):
    return _binary("^", _unary("-", 1948246708), _binary("&", _binary("+", affine_encode(raw_input, 32, 1740558005, _unary("-", 1644718228)), 221), _unary("-", 1)))


def field_58641(raw_input, context):
    return _binary("^", _unary("-", 1172167501), _binary("&", _binary("+", affine_encode(raw_input, 32, _unary("-", 1520962937), 2138248367), 240), _unary("-", 1)))


def field_58888(raw_input, context):
    return _binary("^", 22051, _binary("&", _binary("+", affine_encode(raw_input, 16, 939811737, 1624453002), 216), 65535))


def field_58984(raw_input, context):
    return _binary("^", 221, _binary("&", _binary("+", affine_encode(raw_input, 8, 1210354619, 1745051726), 223), 255))


def field_59075(raw_input, context):
    return _binary("^", 116, _binary("&", _binary("+", affine_encode(raw_input, 8, 1378004427, _unary("-", 1811234354)), 259), 255))


def field_59171(raw_input, context):
    return _binary("^", _unary("-", 543494073), _binary("&", _binary("+", affine_encode(raw_input, 32, _unary("-", 570934083), 1570895720), 220), _unary("-", 1)))


def field_59418(raw_input, context):
    return _binary("^", 45315, _binary("&", _binary("+", affine_encode(raw_input, 16, 1794757953, _unary("-", 2077004633)), 249), 65535))


def field_59522(raw_input, context):
    return _binary("^", 143, _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 1158476787), _unary("-", 850313537)), 230), 255))


def field_59621(raw_input, context):
    return _binary("^", _unary("-", 1069998464), _binary("&", _binary("+", affine_encode(raw_input, 32, 1077803417, _unary("-", 1013562695)), 272), _unary("-", 1)))


def field_59714(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 1804653295), _unary("-", 2063584300)), 273), 255), 37)


def field_60095(raw_input, context):
    return _binary("^", 6, _binary("&", _binary("+", affine_encode(raw_input, 8, 232724183, _unary("-", 1066339840)), 262), 255))


def field_60182(raw_input, context):
    return _binary("^", _binary("&", _binary("+", gray_encode(affine_encode(raw_input, 8, _unary("-", 727666123), _unary("-", 2142515950)), 8), 238), 255), 89)


def field_60285(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, 254250927, _unary("-", 1957691100)), 262), 255), 10)


def field_60531(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 32, _unary("-", 204069663), 1358651495), 242), _unary("-", 1)), 2078432879)


def field_60619(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 1424897049), _unary("-", 1557385530)), 256), 255), 225)


def field_60722(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 1486164605), _unary("-", 1891573023)), 226), 255), 217)


def field_60809(raw_input, context):
    return _binary("^", _unary("-", 799461769), _binary("&", _binary("+", affine_encode(raw_input, 32, 564406777, 1208090843), 223), _unary("-", 1)))


def field_60905(raw_input, context):
    return _binary("^", 156, _binary("&", _binary("+", affine_encode(raw_input, 8, 1542033455, 1350297480), 228), 255))


def field_61008(raw_input, context):
    return _binary("^", 4489, _binary("&", _binary("+", affine_encode(raw_input, 16, _unary("-", 1789136065), _unary("-", 1035241034)), 239), 65535))


def field_61096(raw_input, context):
    return _binary("^", 131, _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 735094325), _unary("-", 494690735)), 220), 255))


def field_61199(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 32, 828957829, 1883358591), 277), _unary("-", 1)), 957811543)


def field_61287(raw_input, context):
    return _binary("^", 178, _binary("&", _binary("+", affine_encode(raw_input, 8, 1006598981, _unary("-", 257673067)), 265), 255))


def field_61382(raw_input, context):
    return _binary("^", 1052258404, _binary("&", _binary("+", affine_encode(raw_input, 32, _unary("-", 1993176237), 1879643014), 260), _unary("-", 1)))


def field_61482(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 1381337289), _unary("-", 2065499544)), 252), 255), 96)


def field_61673(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 16, 439894401, _unary("-", 7192447)), 233), 65535), 10611)


def field_61770(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 32, _unary("-", 622530973), _unary("-", 2124472865)), 228), _unary("-", 1)), 1852140544)


def field_61858(raw_input, context):
    return _binary("^", 191, _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 2009504525), 1884944912), 218), 255))


def field_61953(raw_input, context):
    return _binary("^", 40776, _binary("&", _binary("+", affine_encode(raw_input, 16, _unary("-", 1281531743), 1138376507), 216), 65535))


def field_62204(raw_input, context):
    return _binary("^", 846222089, _binary("&", _binary("+", affine_encode(raw_input, 32, _unary("-", 584740307), _unary("-", 1428693153)), 235), _unary("-", 1)))


def field_62301(raw_input, context):
    return _binary("^", 104, _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 562360447), 510306357), 247), 255))


def field_62396(raw_input, context):
    return _binary("^", 140, _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 1131265665), 1425441610), 223), 255))


def field_62491(raw_input, context):
    return _binary("^", 919045185, _binary("&", _binary("+", affine_encode(raw_input, 32, 1163662825, 565812011), 271), _unary("-", 1)))


def field_62595(raw_input, context):
    return _binary("^", 81, _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 965236297), _unary("-", 1459165613)), 254), 255))


def field_62682(raw_input, context):
    return _binary("^", 55, _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 1812928883), _unary("-", 964240036)), 254), 255))


def field_63087(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 1598424595), _unary("-", 1084143035)), 278), 255), 128)


def field_63174(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, 576216399, 1166237845), 255), 255), 158)


def field_63277(raw_input, context):
    return _binary("^", 461999873, _binary("&", _binary("+", affine_encode(raw_input, 32, 1734676609, 703920095), 272), _unary("-", 1)))


def field_63524(raw_input, context):
    return _binary("^", _unary("-", 1366469447), _binary("&", _binary("+", affine_encode(raw_input, 32, 50498845, _unary("-", 272319116)), 238), _unary("-", 1)))


def field_63612(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, 1218444091, _unary("-", 2091252639)), 251), 255), 8)


def field_63707(raw_input, context):
    return _binary("^", _unary("-", 1954667915), _binary("&", _binary("+", affine_encode(raw_input, 32, 1000034853, _unary("-", 243911872)), 274), _unary("-", 1)))


def field_63807(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, 1730302825, _unary("-", 1857784624)), 242), 255), 28)


def field_64085(raw_input, context):
    return rol8(_binary("^", 39, _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 186263317), 1479447252), 233), 255)), _binary("+", 1, _get(_get(_get(context, "VOI"), "VOc"), 1)))


def field_64164(raw_input, context):
    return ror8(_binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 1086970859), 332018420), 251), 255), 150), _binary("+", 3, _get(_get(_get(context, "VOI"), "VOb"), 3)))


def field_64259(raw_input, context):
    return ror8(_binary("^", 99, _binary("&", _binary("+", affine_encode(raw_input, 8, 843558025, _unary("-", 2002147276)), 252), 255)), _binary("+", 1, _get(_get(_get(context, "VOI"), "VOb"), 1)))


def field_64338(raw_input, context):
    return ror8(_binary("^", 57, _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 327127669), _unary("-", 970713666)), 237), 255)), _binary("+", 6, _get(_get(_get(context, "VOI"), "VOb"), 6)))


def field_64433(raw_input, context):
    return _binary("^", 1756, _binary("&", _binary("+", affine_encode(raw_input, 16, _unary("-", 2135163975), 1027830815), 221), 65535))


def field_64521(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 32, 1892902379, _unary("-", 2112786015)), 216), _unary("-", 1)), 810518037)


def field_64609(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 32, _unary("-", 770080613), 1229534680), 238), _unary("-", 1)), 574719763)


def field_64689(raw_input, context):
    return _binary("^", 129, _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 2103066411), _unary("-", 2047426092)), 247), 255))


def field_64784(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 32, _unary("-", 530126565), 573385999), 261), _unary("-", 1)), _unary("-", 592859926))


def field_64864(raw_input, context):
    return _binary("^", 80, _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 2022139123), _unary("-", 1275270791)), 272), 255))


def field_64951(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 16, _unary("-", 1049765443), _unary("-", 929743809)), 234), 65535), 28905)


def field_65174(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 16, 435064825, 733781919), 230), 65535), 31541)


def field_65271(raw_input, context):
    return _binary("^", 42665, _binary("&", _binary("+", affine_encode(raw_input, 16, 1310417217, _unary("-", 1347021652)), 229), 65535))


def field_65351(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 32, 912937117, _unary("-", 50866240)), 227), _unary("-", 1)), 509497342)


def field_65439(raw_input, context):
    return _binary("^", 10986, _binary("&", _binary("+", affine_encode(raw_input, 16, 1314719047, 700764606), 264), 65535))


def field_65539(raw_input, context):
    return _binary("^", 171682307, _binary("&", _binary("+", affine_encode(raw_input, 32, 547414773, 1414867554), 253), _unary("-", 1)))


def field_65645(raw_input, context):
    return rol8(_binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, 1479279725, _unary("-", 1434170160)), 268), 255), 226), _binary("+", 4, _get(_get(_get(context, "VOI"), "VOc"), 4)))


def field_65906(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 380251373), 736430501), 240), 255), 71)


def field_66036(raw_input, context):
    return _binary("^", 203, _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 1863850081), 1491728318), 217), 255))


def field_66158(raw_input, context):
    return _binary("^", 194, _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 1048257303), _unary("-", 1173419989)), 256), 255))


def field_66431(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, 545070313, 1415090143), 276), 255), 5)


def field_66550(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 999632051), _unary("-", 466416011)), 264), 255), 9)


def field_66673(raw_input, context):
    return _binary("^", 65364, _binary("&", _binary("+", affine_encode(raw_input, 16, _unary("-", 957434775), _unary("-", 1114457040)), 261), 65535))


def field_66804(raw_input, context):
    return _binary("^", 1926618878, _binary("&", _binary("+", affine_encode(raw_input, 32, 1654930655, 169397473), 231), _unary("-", 1)))


def field_66919(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, 656100111, _unary("-", 466897115)), 279), 255), 43)


def field_67049(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 32, _unary("-", 143468989), _unary("-", 254575319)), 232), _unary("-", 1)), _unary("-", 440332999))


def field_67164(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 2004143651), 1264824056), 253), 255), 183)


def field_67294(raw_input, context):
    return _binary("^", _unary("-", 405906305), _binary("&", _binary("+", affine_encode(raw_input, 32, _unary("-", 1560696093), _unary("-", 1352939756)), 242), _unary("-", 1)))


def field_67417(raw_input, context):
    return _binary("^", 216, _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 670128427), _unary("-", 1631230608)), 227), 255))


def field_67833(raw_input, context):
    return _binary("^", 2098872419, _binary("&", _binary("+", affine_encode(raw_input, 32, 1385066025, 301984148), 218), _unary("-", 1)))


def field_67956(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 1905181487), 753492003), 220), 255), 29)


def field_68070(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 1014137047), _unary("-", 1060814508)), 246), 255), 126)


def field_68351(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 16, 628856167, 438313300), 279), 65535), 54719)


def field_68467(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, 795242741, 1952954167), 279), 255), 31)


def field_68589(raw_input, context):
    return _binary("^", 27768, _binary("&", _binary("+", affine_encode(raw_input, 16, _unary("-", 75471141), _unary("-", 2089566206)), 253), 65535))


def field_68712(raw_input, context):
    return _binary("^", 1042472151, _binary("&", _binary("+", affine_encode(raw_input, 32, _unary("-", 1259454111), 1081749771), 244), _unary("-", 1)))


def field_68843(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 124879143), _unary("-", 1917744022)), 265), 255), 199)


def field_68965(raw_input, context):
    return _binary("^", 1094979039, _binary("&", _binary("+", affine_encode(raw_input, 32, _unary("-", 1253948379), 135226436), 278), _unary("-", 1)))


def field_69088(raw_input, context):
    return _binary("^", 158, _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 999868561), _unary("-", 8441953)), 259), 255))


def field_69206(raw_input, context):
    return _binary("^", 54054, _binary("&", _binary("+", affine_encode(raw_input, 16, 2085039537, _unary("-", 1326175122)), 243), 65535))


def field_69477(raw_input, context):
    return _binary("^", 318928636, _binary("&", _binary("+", affine_encode(raw_input, 32, 718635619, 1379151903), 219), _unary("-", 1)))


def field_69600(raw_input, context):
    return _binary("^", 157, _binary("&", _binary("+", affine_encode(raw_input, 8, 2080637973, _unary("-", 50041324)), 254), 255))


def field_69730(raw_input, context):
    return _binary("^", 232, _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 1014880573), 65004309), 235), 255))


def field_69999(raw_input, context):
    return _binary("^", 202, _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 280568767), 419822543), 224), 255))


def field_70121(raw_input, context):
    return _binary("^", 51, _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 549500715), _unary("-", 30466260)), 272), 255))


def field_70235(raw_input, context):
    return _binary("^", 528213953, _binary("&", _binary("+", affine_encode(raw_input, 32, _unary("-", 148250171), 606974696), 230), _unary("-", 1)))


def field_70358(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 32, 1408939423, _unary("-", 553387886)), 267), _unary("-", 1)), _unary("-", 286998892))


def field_70481(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 16, _unary("-", 330601999), _unary("-", 403317399)), 239), 65535), 38859)


def field_70604(raw_input, context):
    return _binary("^", 790334026, _binary("&", _binary("+", affine_encode(raw_input, 32, _unary("-", 1139480735), 1650484049), 236), _unary("-", 1)))


def field_70874(raw_input, context):
    return _binary("^", 13897, _binary("&", _binary("+", affine_encode(raw_input, 16, 901402837, _unary("-", 1244349168)), 263), 65535))


def field_71005(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 16, _unary("-", 422107133), 833595580), 238), 65535), 47581)


def field_71250(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 32, _unary("-", 162256719), 1481082966), 231), _unary("-", 1)), _unary("-", 744531084))


def field_71472(raw_input, context):
    return _binary("^", 137, _binary("&", _binary("+", affine_encode(raw_input, 8, 1200521117, 697604541), 251), 255))


def field_71594(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 32, 1109775119, 1480330560), 246), _unary("-", 1)), _unary("-", 1260790789))


def field_71717(raw_input, context):
    return _binary("^", 106, _binary("&", _binary("+", affine_encode(raw_input, 8, 183605547, 1998241866), 277), 255))


def field_71839(raw_input, context):
    return _binary("^", 107, _binary("&", _binary("+", affine_encode(raw_input, 8, 609867803, _unary("-", 950086269)), 227), 255))


def field_71961(raw_input, context):
    return _binary("^", 31111, _binary("&", _binary("+", affine_encode(raw_input, 16, 1785436987, _unary("-", 1096156026)), 239), 65535))


def field_72092(raw_input, context):
    return _binary("^", 66, _binary("&", _binary("+", affine_encode(raw_input, 8, 1632364595, 693596822), 232), 255))


def field_72357(raw_input, context):
    return _binary("^", 34723, _binary("&", _binary("+", affine_encode(raw_input, 16, _unary("-", 140740675), _unary("-", 525974762)), 217), 65535))


def field_72489(raw_input, context):
    return _binary("^", 175, _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 1910292773), _unary("-", 1700062793)), 224), 255))


def field_72611(raw_input, context):
    return _binary("^", 1642706912, _binary("&", _binary("+", affine_encode(raw_input, 32, _unary("-", 1219171115), _unary("-", 1815618918)), 242), _unary("-", 1)))


def field_72734(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 1970353685), 1412757069), 279), 255), 88)


def field_72856(raw_input, context):
    return _binary("^", 225501431, _binary("&", _binary("+", affine_encode(raw_input, 32, 2077608861, 1929821024), 270), _unary("-", 1)))


def field_72971(raw_input, context):
    return _binary("^", _unary("-", 1518936348), _binary("&", _binary("+", affine_encode(raw_input, 32, 1615897685, 2084849597), 238), _unary("-", 1)))


def field_73090(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 32, _unary("-", 1598087933), _unary("-", 1669512266)), 221), _unary("-", 1)), 1783968700)


def field_73352(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 32, _unary("-", 1526290863), 2132571425), 228), _unary("-", 1)), 1170662506)


def field_73487(raw_input, context):
    return _binary("^", _unary("-", 1757500023), _binary("&", _binary("+", affine_encode(raw_input, 32, 1984257469, _unary("-", 1756453418)), 225), _unary("-", 1)))


def field_73611(raw_input, context):
    return _binary("^", _unary("-", 2003985195), _binary("&", _binary("+", affine_encode(raw_input, 32, _unary("-", 1720767435), 625271156), 242), _unary("-", 1)))


def field_73726(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 16, 678751789, _unary("-", 1330838026)), 269), 65535), 2536)


def field_73849(raw_input, context):
    return _binary("^", 169, _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 682019667), 10328855), 270), 255))


def field_73979(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 16, _unary("-", 816483971), _unary("-", 2140749656)), 226), 65535), 51859)


def field_74241(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 16, 1665502263, _unary("-", 1096322666)), 275), 65535), 18856)


def field_74376(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 1668151303), _unary("-", 630122210)), 243), 255), 138)


def field_74638(raw_input, context):
    return _binary("^", 497974954, _binary("&", _binary("+", affine_encode(raw_input, 32, 448339055, _unary("-", 156053138)), 219), _unary("-", 1)))


def field_74769(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 32, 1308480601, 60673671), 262), _unary("-", 1)), 525474805)


def field_74888(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 32, _unary("-", 716312397), 1237847455), 243), _unary("-", 1)), _unary("-", 267305416))


def field_75012(raw_input, context):
    return _binary("^", 18115, _binary("&", _binary("+", affine_encode(raw_input, 16, 956384849, 1779020889), 257), 65535))


def field_75135(raw_input, context):
    return _binary("^", 165816258, _binary("&", _binary("+", affine_encode(raw_input, 32, 208886579, 1661433661), 250), _unary("-", 1)))


def field_75266(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, 475178705, 1095804288), 248), 255), 209)


def field_75384(raw_input, context):
    return _binary("^", 214, _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 230573713), _unary("-", 1561778548)), 242), 255))


def field_75519(raw_input, context):
    return _binary("^", _unary("-", 1013012316), _binary("&", _binary("+", affine_encode(raw_input, 32, 1206239091, 114345563), 256), _unary("-", 1)))


def field_75635(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 1604776809), 825190157), 250), 255), 189)


def field_75765(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 32, _unary("-", 280047607), 1114502268), 224), _unary("-", 1)), 324303563)


def field_75880(raw_input, context):
    return _binary("^", _binary("&", _binary("+", gray_encode(affine_encode(raw_input, 8, 189049735, _unary("-", 1147483974)), 8), 273), 255), 142)


def field_76002(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 16, _unary("-", 796522841), _unary("-", 1503669823)), 228), 65535), 3956)


def field_76272(raw_input, context):
    return _binary("^", 516418215, _binary("&", _binary("+", affine_encode(raw_input, 32, 941133473, _unary("-", 1820320025)), 254), _unary("-", 1)))


def field_76395(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 16, _unary("-", 1600123451), 31647442), 218), 65535), 55535)


def field_76673(raw_input, context):
    return _binary("^", 14024, _binary("&", _binary("+", affine_encode(raw_input, 16, 1304715803, 1221651214), 252), 65535))


def field_76788(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 16, 1593302637, _unary("-", 2038523402)), 233), 65535), 16381)


def field_76911(raw_input, context):
    return _binary("^", 157, _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 1747814117), 1892979827), 221), 255))


def field_77037(raw_input, context):
    return _binary("^", 151, _binary("&", _binary("+", affine_encode(raw_input, 8, 772067091, _unary("-", 977575723)), 250), 255))


def field_77472(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, 1686178191, _unary("-", 916957919)), 279), 255), 250)


def field_77634(raw_input, context):
    return _binary("^", 381778833, _binary("&", _binary("+", affine_encode(raw_input, 32, 1899515855, _unary("-", 1355242126)), 276), _unary("-", 1)))


def field_77722(raw_input, context):
    return _binary("^", 1388479136, _binary("&", _binary("+", affine_encode(raw_input, 32, _unary("-", 468237929), 638811699), 216), _unary("-", 1)))


def field_77810(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 750341879), _unary("-", 1495457183)), 223), 255), 202)


def field_77889(raw_input, context):
    return _binary("^", 243, _binary("&", _binary("+", affine_encode(raw_input, 8, 59119703, 1413903925), 257), 255))


def field_77976(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 32, _unary("-", 464299733), 466682720), 217), _unary("-", 1)), _unary("-", 1871007178))


def field_78064(raw_input, context):
    return _binary("^", 2052246948, _binary("&", _binary("+", affine_encode(raw_input, 32, 978755387, _unary("-", 879107961)), 273), _unary("-", 1)))


def field_78152(raw_input, context):
    return _binary("^", _unary("-", 1674728327), _binary("&", _binary("+", affine_encode(raw_input, 32, 1082145015, 1168604962), 272), _unary("-", 1)))


def field_78240(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, 1434068241, _unary("-", 1952180178)), 255), 255), 200)


def field_78589(raw_input, context):
    return _binary("^", 60938, _binary("&", _binary("+", affine_encode(raw_input, 16, 567178523, _unary("-", 180540765)), 273), 65535))


def field_78689(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 1022158389), _unary("-", 74031615)), 234), 255), 10)


def field_78777(raw_input, context):
    return _binary("^", 45, _binary("&", _binary("+", affine_encode(raw_input, 8, 1918364771, _unary("-", 1888568134)), 219), 255))


def field_78864(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 32, 1507547425, 1515305382), 236), _unary("-", 1)), _unary("-", 1930087684))


def field_78944(raw_input, context):
    return _binary("^", 41791, _binary("&", _binary("+", affine_encode(raw_input, 16, _unary("-", 1478687385), 55988478), 225), 65535))


def field_79040(raw_input, context):
    return _binary("^", 212, _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 937423045), 1570715815), 255), 255))


def field_79123(raw_input, context):
    return _binary("^", 34583, _binary("&", _binary("+", affine_encode(raw_input, 16, _unary("-", 36177379), _unary("-", 917214828)), 250), 65535))


def field_79220(raw_input, context):
    return _binary("^", 121, _binary("&", _binary("+", affine_encode(raw_input, 8, 103816627, _unary("-", 1889132649)), 227), 255))


def field_79299(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, 949108823, 675262967), 222), 255), 94)


def field_79386(raw_input, context):
    return _binary("^", _unary("-", 755796304), _binary("&", _binary("+", affine_encode(raw_input, 32, _unary("-", 343832869), _unary("-", 1875484340)), 234), _unary("-", 1)))


def field_79478(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 16, 1117476107, _unary("-", 1433418731)), 220), 65535), 58911)


def field_79642(raw_input, context):
    return _binary("^", 94, _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 416196407), 223912020), 229), 255))


def field_79737(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, 186383231, 1239642066), 246), 255), 80)


def field_79816(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 1838603323), 779028252), 272), 255), 68)


def field_79903(raw_input, context):
    return _binary("^", _binary("&", _binary("+", gray_encode(affine_encode(raw_input, 8, 998595759, 525639946), 8), 255), 255), 135)


def field_79990(raw_input, context):
    return _binary("^", 23043, _binary("&", _binary("+", affine_encode(raw_input, 16, 1898376105, 855015699), 226), 65535))


def field_80086(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 32, _unary("-", 545634867), _unary("-", 1116414564)), 245), _unary("-", 1)), 1134363845)


def field_80170(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, 2093130463, _unary("-", 26857885)), 239), 255), 94)


def field_80266(raw_input, context):
    return _binary("^", 133, _binary("&", _binary("+", affine_encode(raw_input, 8, 1781167903, _unary("-", 1217896264)), 257), 255))


def field_80357(raw_input, context):
    return _binary("^", _unary("-", 1498762387), _binary("&", _binary("+", affine_encode(raw_input, 32, _unary("-", 933042831), 1063098007), 255), _unary("-", 1)))


def field_80446(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, 1166375821, _unary("-", 225908569)), 226), 255), 17)


def field_80525(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 1417342275), _unary("-", 1080037942)), 224), 255), 208)


def field_80612(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 16, 624852919, 617976172), 232), 65535), 21952)


def field_80708(raw_input, context):
    return _binary("^", _unary("-", 906286665), _binary("&", _binary("+", affine_encode(raw_input, 32, 1177870139, 1460581745), 225), _unary("-", 1)))


def field_80792(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 32, 303627925, _unary("-", 1163045235)), 229), _unary("-", 1)), 1230950608)


def field_80889(raw_input, context):
    return _binary("^", 203, _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 454391405), _unary("-", 528095395)), 253), 255))


def field_81086(raw_input, context):
    return _binary("^", 9860, _binary("&", _binary("+", affine_encode(raw_input, 16, _unary("-", 366636471), _unary("-", 2080621239)), 243), 65535))


def field_81167(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 603899929), 1419967287), 230), 255), 102)


def field_81254(raw_input, context):
    return _binary("^", 77, _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 1176521497), _unary("-", 1849290730)), 251), 255))


def field_81349(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 1127593911), _unary("-", 518973318)), 252), 255), 119)


def field_81642(raw_input, context):
    return _binary("^", _unary("-", 1574233528), _binary("&", _binary("+", affine_encode(raw_input, 32, _unary("-", 541682311), 1155662665), 257), _unary("-", 1)))


def field_81730(raw_input, context):
    return _binary("^", 37052, _binary("&", _binary("+", affine_encode(raw_input, 16, _unary("-", 834323093), 1831576237), 244), 65535))


def field_82047(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 32, 1896296985, _unary("-", 1287606531)), 274), _unary("-", 1)), 493272571)


def field_82147(raw_input, context):
    return _binary("^", 63, _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 1879190913), _unary("-", 634566948)), 260), 255))


def field_82358(raw_input, context):
    return _binary("^", 32643, _binary("&", _binary("+", affine_encode(raw_input, 16, 1108266589, _unary("-", 1667673801)), 248), 65535))


def field_82454(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, 406991803, _unary("-", 2111143277)), 224), 255), 222)


def field_82533(raw_input, context):
    return _binary("^", 163, _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 1090339595), _unary("-", 247726132)), 250), 255))


def field_82620(raw_input, context):
    return _binary("^", 53317, _binary("&", _binary("+", affine_encode(raw_input, 16, _unary("-", 153356185), _unary("-", 1973852806)), 245), 65535))


def field_82712(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 1034414883), _unary("-", 1995433386)), 234), 255), 113)


def field_82808(raw_input, context):
    return _binary("^", 136, _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 621259627), _unary("-", 1014473250)), 242), 255))


def field_82895(raw_input, context):
    return _binary("^", _unary("-", 803765688), _binary("&", _binary("+", affine_encode(raw_input, 32, _unary("-", 448711259), 1050761831), 219), _unary("-", 1)))


def field_82979(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 32, _unary("-", 420563867), 297247709), 258), _unary("-", 1)), _unary("-", 1430095121))


def field_83076(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 32, _unary("-", 21324191), _unary("-", 2106151639)), 246), _unary("-", 1)), 2122711735)


def field_83270(raw_input, context):
    return _binary("^", 58387, _binary("&", _binary("+", affine_encode(raw_input, 16, _unary("-", 1821748943), _unary("-", 414039372)), 235), 65535))


def field_83362(raw_input, context):
    return _binary("^", 25960, _binary("&", _binary("+", affine_encode(raw_input, 16, _unary("-", 1692929143), 1130315357), 231), 65535))


def field_83443(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, 1203578343, 2120762935), 247), 255), 68)


def field_83530(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 1637506237), 1934994551), 255), 255), 5)


def field_83748(raw_input, context):
    return _binary("^", 255, _binary("&", _binary("+", affine_encode(raw_input, 8, _unary("-", 2030437047), 1281839470), 229), 255))


def field_83835(raw_input, context):
    return _binary("^", _binary("&", _binary("+", affine_encode(raw_input, 8, 160042415, 303671603), 248), 255), 233)


FIELD_ENCODERS = {
    55976: field_55976,
    56518: field_56518,
    56613: field_56613,
    56717: field_56717,
    56813: field_56813,
    56912: field_56912,
    57013: field_57013,
    57101: field_57101,
    57197: field_57197,
    57296: field_57296,
    57392: field_57392,
    57488: field_57488,
    57591: field_57591,
    57678: field_57678,
    57773: field_57773,
    57876: field_57876,
    57972: field_57972,
    58068: field_58068,
    58156: field_58156,
    58259: field_58259,
    58346: field_58346,
    58449: field_58449,
    58545: field_58545,
    58641: field_58641,
    58888: field_58888,
    58984: field_58984,
    59075: field_59075,
    59171: field_59171,
    59418: field_59418,
    59522: field_59522,
    59621: field_59621,
    59714: field_59714,
    60095: field_60095,
    60182: field_60182,
    60285: field_60285,
    60531: field_60531,
    60619: field_60619,
    60722: field_60722,
    60809: field_60809,
    60905: field_60905,
    61008: field_61008,
    61096: field_61096,
    61199: field_61199,
    61287: field_61287,
    61382: field_61382,
    61482: field_61482,
    61673: field_61673,
    61770: field_61770,
    61858: field_61858,
    61953: field_61953,
    62204: field_62204,
    62301: field_62301,
    62396: field_62396,
    62491: field_62491,
    62595: field_62595,
    62682: field_62682,
    63087: field_63087,
    63174: field_63174,
    63277: field_63277,
    63524: field_63524,
    63612: field_63612,
    63707: field_63707,
    63807: field_63807,
    64085: field_64085,
    64164: field_64164,
    64259: field_64259,
    64338: field_64338,
    64433: field_64433,
    64521: field_64521,
    64609: field_64609,
    64689: field_64689,
    64784: field_64784,
    64864: field_64864,
    64951: field_64951,
    65174: field_65174,
    65271: field_65271,
    65351: field_65351,
    65439: field_65439,
    65539: field_65539,
    65645: field_65645,
    65906: field_65906,
    66036: field_66036,
    66158: field_66158,
    66431: field_66431,
    66550: field_66550,
    66673: field_66673,
    66804: field_66804,
    66919: field_66919,
    67049: field_67049,
    67164: field_67164,
    67294: field_67294,
    67417: field_67417,
    67833: field_67833,
    67956: field_67956,
    68070: field_68070,
    68351: field_68351,
    68467: field_68467,
    68589: field_68589,
    68712: field_68712,
    68843: field_68843,
    68965: field_68965,
    69088: field_69088,
    69206: field_69206,
    69477: field_69477,
    69600: field_69600,
    69730: field_69730,
    69999: field_69999,
    70121: field_70121,
    70235: field_70235,
    70358: field_70358,
    70481: field_70481,
    70604: field_70604,
    70874: field_70874,
    71005: field_71005,
    71250: field_71250,
    71472: field_71472,
    71594: field_71594,
    71717: field_71717,
    71839: field_71839,
    71961: field_71961,
    72092: field_72092,
    72357: field_72357,
    72489: field_72489,
    72611: field_72611,
    72734: field_72734,
    72856: field_72856,
    72971: field_72971,
    73090: field_73090,
    73352: field_73352,
    73487: field_73487,
    73611: field_73611,
    73726: field_73726,
    73849: field_73849,
    73979: field_73979,
    74241: field_74241,
    74376: field_74376,
    74638: field_74638,
    74769: field_74769,
    74888: field_74888,
    75012: field_75012,
    75135: field_75135,
    75266: field_75266,
    75384: field_75384,
    75519: field_75519,
    75635: field_75635,
    75765: field_75765,
    75880: field_75880,
    76002: field_76002,
    76272: field_76272,
    76395: field_76395,
    76673: field_76673,
    76788: field_76788,
    76911: field_76911,
    77037: field_77037,
    77472: field_77472,
    77634: field_77634,
    77722: field_77722,
    77810: field_77810,
    77889: field_77889,
    77976: field_77976,
    78064: field_78064,
    78152: field_78152,
    78240: field_78240,
    78589: field_78589,
    78689: field_78689,
    78777: field_78777,
    78864: field_78864,
    78944: field_78944,
    79040: field_79040,
    79123: field_79123,
    79220: field_79220,
    79299: field_79299,
    79386: field_79386,
    79478: field_79478,
    79642: field_79642,
    79737: field_79737,
    79816: field_79816,
    79903: field_79903,
    79990: field_79990,
    80086: field_80086,
    80170: field_80170,
    80266: field_80266,
    80357: field_80357,
    80446: field_80446,
    80525: field_80525,
    80612: field_80612,
    80708: field_80708,
    80792: field_80792,
    80889: field_80889,
    81086: field_81086,
    81167: field_81167,
    81254: field_81254,
    81349: field_81349,
    81642: field_81642,
    81730: field_81730,
    82047: field_82047,
    82147: field_82147,
    82358: field_82358,
    82454: field_82454,
    82533: field_82533,
    82620: field_82620,
    82712: field_82712,
    82808: field_82808,
    82895: field_82895,
    82979: field_82979,
    83076: field_83076,
    83270: field_83270,
    83362: field_83362,
    83443: field_83443,
    83530: field_83530,
    83748: field_83748,
    83835: field_83835,
}
