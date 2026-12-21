# -*- coding: utf-8 -*-
"""长值 ARX 置换: arx_block(正向, 18轮) + arx_body(分块) + ARXBlockInverter(逆向, 纯Python传播)。
逆向用符号 DAG + hash-consing; 通过 inspect 读本模块内 arx_block 源构图, 自包含无外部耦合。"""
import inspect
import re
import struct

from algorithm.ciphers.primitives import MASK64, ror64


def _a(x):
    return x & MASK64


def arx_block(state: list[int], msg: list[int]) -> list[int]:
    """state: 至少 21 长度的列表(下标对齐 result[i]); msg: 8 长度 m0..m7。
    返回 a3[0..7]。"""
    result = state
    a2 = msg
    R = ror64

    # ---- 开头读入（严格对应反编译） ----
    v3 = a2[0]
    v4 = a2[1]
    v5 = result[1]
    v6 = result[2]
    v8 = result[7]
    v7 = result[8]
    v9 = result[18]
    v10 = result[19]
    v11 = a2[2]
    v12 = a2[3]
    v13 = a2[4]
    v14 = a2[5]
    v15 = a2[6]
    v16 = a2[7]
    v17 = result[3]
    v18 = result[4]
    v20 = result[5]
    v19 = result[6]
    v21 = _a(v6 + v4)
    v22 = _a(v5 + v3)
    v23 = _a(v10 + v8)
    v24 = _a(v9 + v19)
    v25 = _a(v7 + v16)
    v26 = _a(v22 + v21)
    v27 = _a(v17 + v11 + v18 + v12)
    v28 = _a(v9 + v19 + v14)
    v29 = v26 ^ R(v21, 18)
    v30 = _a(v10 + v8 + v15 + v25)
    v31 = v27 ^ R(_a(v18 + v12), 28)
    v32 = _a(v20 + v13 + v28)
    v33 = v30 ^ R(v25, 27)
    v34 = _a(v27 + v29)
    v35 = v32 ^ R(v28, 45)
    v36 = _a(v31 + v26)
    v37 = v34 ^ R(v29, 31)
    v38 = _a(v32 + v33)
    v39 = _a(v35 + v30)
    v40 = v36 ^ R(v31, 22)
    v41 = v38 ^ R(v33, 37)
    v42 = _a(v38 + v37)
    v43 = result[9]
    v44 = result[20]
    v45 = v39 ^ R(v35, 50)
    v46 = _a(v39 + v40)
    v47 = v42 ^ R(v37, 47)
    v48 = _a(v41 + v34)
    v49 = v46 ^ R(v40, 15)
    v50 = _a(v45 + v36)
    v51 = v48 ^ R(v41, 25)
    v52 = _a(v46 + v47)
    v53 = v50 ^ R(v45, 28)
    v54 = _a(v49 + v42)
    v55 = _a(v51 + v50)
    v56 = _a((v52 ^ R(v47, 20)) + v17)
    v57 = _a(v44 + v7)
    v58 = _a(v53 + v48)
    v59 = _a((v54 ^ R(v49, 8)) + v20)
    v60 = _a(v43 + (v55 ^ R(v51, 55)))
    v61 = _a(v56 + v6 + v55)
    v60 = _a(v60 + 1)
    v62 = _a((v58 ^ R(v53, 10)) + v10 + v8)
    v63 = _a(v59 + v18 + v58)
    v64 = v61 ^ R(v56, 25)
    v65 = _a(v44 + v7 + v52 + v60)
    v66 = _a(v54 + v19 + v62)
    v67 = v63 ^ R(v59, 34)
    v68 = v65 ^ R(v60, 40)
    v69 = _a(v63 + v64)
    v70 = v66 ^ R(v62, 30)
    v71 = _a(v67 + v61)
    v72 = v69 ^ R(v64, 51)
    v73 = _a(v68 + v66)
    v74 = _a(v70 + v65)
    v75 = v71 ^ R(v67, 47)
    v76 = v73 ^ R(v68, 14)
    v77 = _a(v73 + v72)
    v78 = v74 ^ R(v70, 54)
    v79 = _a(v74 + v75)
    v80 = v77 ^ R(v72, 39)
    v81 = _a(v76 + v69)
    v82 = _a(v78 + v71)
    v83 = v79 ^ R(v75, 35)
    v84 = v81 ^ R(v76, 21)
    v85 = _a(v80 + v79)
    v86 = v82 ^ R(v78, 25)
    v87 = _a(v83 + v77)
    v88 = _a(v84 + v82)
    v89 = _a((v85 ^ R(v80, 56)) + v18)
    v90 = _a(v9 + v43)
    v91 = _a(v86 + v81)
    v92 = _a((v87 ^ R(v83, 42)) + v19)
    v93 = _a(v5 + (v88 ^ R(v84, 29)))
    v94 = _a(v89 + v17 + v88)
    v93 = _a(v93 + 2)
    v95 = _a((v91 ^ R(v86, 8)) + v44 + v7)
    v96 = _a(v92 + v20 + v91)
    v97 = v94 ^ R(v89, 18)
    v98 = _a(v9 + v43 + v85 + v93)
    v99 = _a(v87 + v8 + v95)
    v100 = v96 ^ R(v92, 28)
    v101 = v98 ^ R(v93, 27)
    v102 = _a(v97 + v96)
    v103 = v99 ^ R(v95, 45)
    v104 = _a(v100 + v94)
    v105 = v102 ^ R(v97, 31)
    v106 = _a(v101 + v99)
    v107 = _a(v98 + v103)
    v108 = v104 ^ R(v100, 22)
    v109 = v106 ^ R(v101, 37)
    v110 = _a(v106 + v105)
    v111 = v107 ^ R(v103, 50)
    v112 = _a(v107 + v108)
    v113 = v110 ^ R(v105, 47)
    v114 = _a(v109 + v102)
    v115 = _a(v111 + v104)
    v116 = v112 ^ R(v108, 15)
    v117 = v114 ^ R(v109, 25)
    v118 = _a(v113 + v112)
    v119 = v115 ^ R(v111, 28)
    v120 = _a(v110 + v116)
    v121 = _a(v117 + v115)
    v122 = _a((v118 ^ R(v113, 20)) + v20)
    v123 = _a(v10 + v5)
    v124 = _a(v119 + v114)
    v125 = _a((v120 ^ R(v116, 8)) + v8)
    v126 = _a(v6 + (v121 ^ R(v117, 55)))
    v127 = _a(v122 + v18 + v121)
    v126 = _a(v126 + 3)
    v128 = _a((v124 ^ R(v119, 10)) + v9 + v43)
    v129 = _a(v125 + v19 + v124)
    v130 = v127 ^ R(v122, 25)
    v131 = _a(v10 + v5 + v118 + v126)
    v132 = _a(v120 + v7 + v128)
    v133 = v129 ^ R(v125, 34)
    v134 = v131 ^ R(v126, 40)
    v135 = _a(v130 + v129)
    v136 = v132 ^ R(v128, 30)
    v137 = _a(v127 + v133)
    v138 = v135 ^ R(v130, 51)
    v139 = _a(v134 + v132)
    v140 = _a(v131 + v136)
    v141 = v137 ^ R(v133, 47)
    v142 = v139 ^ R(v134, 14)
    v143 = _a(v139 + v138)
    v144 = v140 ^ R(v136, 54)
    v145 = _a(v140 + v141)
    v146 = v143 ^ R(v138, 39)
    v147 = _a(v142 + v135)
    v148 = _a(v144 + v137)
    v149 = v145 ^ R(v141, 35)
    v150 = v147 ^ R(v142, 21)
    v151 = _a(v146 + v145)
    v152 = v148 ^ R(v144, 25)
    v153 = _a(v150 + v148)
    v154 = _a(v143 + v149)
    v155 = v153 ^ R(v150, 29)
    v156 = _a((v151 ^ R(v146, 56)) + v19)
    v157 = _a(v44 + v6)
    v158 = _a(v147 + v152)
    v159 = _a((v154 ^ R(v149, 42)) + v7)
    v160 = _a(v156 + v20 + v153)
    v161 = _a(v17 + v155 + 4)
    v162 = _a((v158 ^ R(v152, 8)) + v10 + v5)
    v163 = _a(v158 + v8 + v159)
    v164 = v160 ^ R(v156, 18)
    v165 = _a(v44 + v6 + v151 + v161)
    v166 = _a(v154 + v43 + v162)
    v167 = v163 ^ R(v159, 28)
    v168 = v165 ^ R(v161, 27)
    v169 = _a(v164 + v163)
    v170 = v166 ^ R(v162, 45)
    v171 = _a(v160 + v167)
    v172 = v169 ^ R(v164, 31)
    v173 = _a(v168 + v166)
    v174 = _a(v165 + v170)
    v175 = v171 ^ R(v167, 22)
    v176 = v173 ^ R(v168, 37)
    v177 = _a(v173 + v172)
    v178 = v174 ^ R(v170, 50)
    v179 = _a(v174 + v175)
    v180 = v177 ^ R(v172, 47)
    v181 = _a(v176 + v169)
    v182 = v179 ^ R(v175, 15)
    v183 = _a(v178 + v171)
    v184 = v181 ^ R(v176, 25)
    v185 = _a(v180 + v179)
    v186 = v183 ^ R(v178, 28)
    v187 = _a(v184 + v183)
    v188 = _a(v177 + v182)
    v189 = v187 ^ R(v184, 55)
    v190 = _a((v185 ^ R(v180, 20)) + v8)
    v191 = _a(v9 + v17)
    v192 = _a(v181 + v186)
    v193 = v192 ^ R(v186, 10)
    v194 = _a((v188 ^ R(v182, 8)) + v43)
    v195 = _a(v190 + v19 + v187)
    v196 = _a(v18 + v189 + 5)
    v197 = _a(v192 + v7 + v194)
    v198 = _a(v193 + v44 + v6)
    v199 = v195 ^ R(v190, 25)
    v200 = _a(v191 + v185 + v196)
    v201 = v197 ^ R(v194, 34)
    v202 = _a(v188 + v5 + v198)
    v203 = v200 ^ R(v196, 40)
    v204 = _a(v199 + v197)
    v205 = v202 ^ R(v198, 30)
    v206 = _a(v195 + v201)
    v207 = v204 ^ R(v199, 51)
    v208 = _a(v203 + v202)
    v209 = _a(v200 + v205)
    v210 = v206 ^ R(v201, 47)
    v211 = v208 ^ R(v203, 14)
    v212 = _a(v208 + v207)
    v213 = v209 ^ R(v205, 54)
    v214 = _a(v209 + v210)
    v215 = v212 ^ R(v207, 39)
    v216 = _a(v211 + v204)
    v217 = v214 ^ R(v210, 35)
    v218 = _a(v213 + v206)
    v219 = v216 ^ R(v211, 21)
    v220 = _a(v215 + v214)
    v221 = v218 ^ R(v213, 25)
    v222 = _a(v219 + v218)
    v223 = _a(v212 + v217)
    v224 = v222 ^ R(v219, 29)
    v225 = _a((v220 ^ R(v215, 56)) + v7)
    v226 = _a(v10 + v18)
    v227 = _a(v216 + v221)
    v228 = v227 ^ R(v221, 8)
    v229 = _a((v223 ^ R(v217, 42)) + v5)
    v230 = _a(v225 + v8 + v222)
    v231 = _a(v20 + v224 + 6)
    v232 = _a(v227 + v43 + v229)
    v233 = _a(v228 + v191)
    v234 = v230 ^ R(v225, 18)
    v235 = _a(v226 + v220 + v231)
    v236 = v232 ^ R(v229, 28)
    v237 = _a(v223 + v6 + v233)
    v238 = v235 ^ R(v231, 27)
    v239 = _a(v234 + v232)
    v240 = v237 ^ R(v233, 45)
    v241 = _a(v230 + v236)
    v242 = v239 ^ R(v234, 31)
    v243 = _a(v238 + v237)
    v244 = _a(v235 + v240)
    v245 = v241 ^ R(v236, 22)
    v246 = v243 ^ R(v238, 37)
    v247 = _a(v243 + v242)
    v248 = v244 ^ R(v240, 50)
    v249 = _a(v244 + v245)
    v250 = v247 ^ R(v242, 47)
    v251 = _a(v246 + v239)
    v252 = v249 ^ R(v245, 15)
    v253 = _a(v248 + v241)
    v254 = v251 ^ R(v246, 25)
    v255 = _a(v250 + v249)
    v256 = v253 ^ R(v248, 28)
    v257 = _a(v254 + v253)
    v258 = _a(v247 + v252)
    v259 = v257 ^ R(v254, 55)
    v260 = _a((v255 ^ R(v250, 20)) + v43)
    v261 = _a(v44 + v20)
    v262 = _a(v251 + v256)
    v263 = v262 ^ R(v256, 10)
    v264 = _a((v258 ^ R(v252, 8)) + v6)
    v265 = _a(v260 + v7 + v257)
    v266 = _a(v19 + v259 + 7)
    v267 = _a(v262 + v5 + v264)
    v268 = _a(v263 + v226)
    v269 = v265 ^ R(v260, 25)
    v270 = _a(v261 + v255 + v266)
    v271 = v267 ^ R(v264, 34)
    v272 = _a(v258 + v17 + v268)
    v273 = v270 ^ R(v266, 40)
    v274 = _a(v269 + v267)
    v275 = v272 ^ R(v268, 30)
    v276 = _a(v265 + v271)
    v277 = v274 ^ R(v269, 51)
    v278 = _a(v273 + v272)
    v279 = _a(v270 + v275)
    v280 = v276 ^ R(v271, 47)
    v281 = v278 ^ R(v273, 14)
    v282 = _a(v278 + v277)
    v283 = v279 ^ R(v275, 54)
    v284 = _a(v279 + v280)
    v285 = v282 ^ R(v277, 39)
    v286 = _a(v281 + v274)
    v287 = v284 ^ R(v280, 35)
    v288 = _a(v283 + v276)
    v289 = v286 ^ R(v281, 21)
    v290 = _a(v285 + v284)
    v291 = v288 ^ R(v283, 25)
    v292 = _a(v289 + v288)
    v293 = _a(v282 + v287)
    v294 = v292 ^ R(v289, 29)
    v295 = _a((v290 ^ R(v285, 56)) + v5)
    v296 = _a(v286 + v291)
    v297 = v296 ^ R(v291, 8)
    v298 = _a((v293 ^ R(v287, 42)) + v17)
    v299 = _a(v295 + v43 + v292)
    v300 = _a(v8 + v294 + 8)
    v301 = _a(v296 + v6 + v298)
    v302 = _a(v297 + v261)
    v303 = v299 ^ R(v295, 18)
    v304 = _a(v24 + v290 + v300)
    v305 = v301 ^ R(v298, 28)
    v306 = _a(v293 + v18 + v302)
    v307 = v304 ^ R(v300, 27)
    v308 = _a(v303 + v301)
    v309 = v306 ^ R(v302, 45)
    v310 = _a(v299 + v305)
    v311 = v308 ^ R(v303, 31)
    v312 = _a(v307 + v306)
    v313 = _a(v304 + v309)
    v314 = v310 ^ R(v305, 22)
    v315 = v312 ^ R(v307, 37)
    v316 = _a(v312 + v311)
    v317 = v313 ^ R(v309, 50)
    v318 = _a(v313 + v314)
    v319 = v316 ^ R(v311, 47)
    v320 = _a(v315 + v308)
    v321 = v318 ^ R(v314, 15)
    v322 = _a(v317 + v310)
    v323 = v320 ^ R(v315, 25)
    v324 = _a(v319 + v318)
    v325 = v322 ^ R(v317, 28)
    v326 = _a(v323 + v322)
    v327 = _a(v316 + v321)
    v328 = v326 ^ R(v323, 55)
    v329 = _a((v324 ^ R(v319, 20)) + v6)
    v330 = _a(v320 + v325)
    v331 = v330 ^ R(v325, 10)
    v332 = _a((v327 ^ R(v321, 8)) + v18)
    v333 = _a(v329 + v5 + v326)
    v334 = _a(v7 + v328 + 9)
    v335 = _a(v330 + v17 + v332)
    v336 = _a(v331 + v24)
    v337 = v333 ^ R(v329, 25)
    v338 = _a(v23 + v324 + v334)
    v339 = v335 ^ R(v332, 34)
    v340 = _a(v327 + v20 + v336)
    v341 = v338 ^ R(v334, 40)
    v342 = _a(v337 + v335)
    v343 = v340 ^ R(v336, 30)
    v344 = _a(v333 + v339)
    v345 = v342 ^ R(v337, 51)
    v346 = _a(v341 + v340)
    v347 = _a(v338 + v343)
    v348 = v344 ^ R(v339, 47)
    v349 = v346 ^ R(v341, 14)
    v350 = _a(v346 + v345)
    v351 = v347 ^ R(v343, 54)
    v352 = _a(v347 + v348)
    v353 = v350 ^ R(v345, 39)
    v354 = _a(v349 + v342)
    v355 = v352 ^ R(v348, 35)
    v356 = _a(v351 + v344)
    v357 = v354 ^ R(v349, 21)
    v358 = _a(v353 + v352)
    v359 = v356 ^ R(v351, 25)
    v360 = _a(v357 + v356)
    v361 = _a(v350 + v355)
    v362 = _a(v354 + v359)
    v363 = v360 ^ R(v357, 29)
    v364 = _a((v358 ^ R(v353, 56)) + v17)
    v365 = _a((v361 ^ R(v355, 42)) + v20)
    v366 = _a((v362 ^ R(v359, 8)) + v23)
    v367 = _a(v364 + v6 + v360)
    v368 = _a(v43 + v363 + 10)
    v369 = _a(v362 + v18 + v365)
    v370 = _a(v361 + v19 + v366)
    v371 = v367 ^ R(v364, 18)
    v372 = _a(v57 + v358 + v368)
    v373 = v369 ^ R(v365, 28)
    v374 = v370 ^ R(v366, 45)
    v375 = v372 ^ R(v368, 27)
    v376 = _a(v371 + v369)
    v377 = _a(v367 + v373)
    v378 = _a(v372 + v374)
    v379 = v376 ^ R(v371, 31)
    v380 = _a(v375 + v370)
    v381 = v377 ^ R(v373, 22)
    v382 = v378 ^ R(v374, 50)
    v383 = v380 ^ R(v375, 37)
    v384 = _a(v380 + v379)
    v385 = _a(v378 + v381)
    v386 = _a(v382 + v377)
    v387 = v384 ^ R(v379, 47)
    v388 = _a(v383 + v376)
    v389 = v385 ^ R(v381, 15)
    v390 = v386 ^ R(v382, 28)
    v391 = v388 ^ R(v383, 25)
    v392 = _a(v387 + v385)
    v393 = _a(v388 + v390)
    v394 = _a(v391 + v386)
    v395 = _a(v384 + v389)
    v396 = _a((v392 ^ R(v387, 20)) + v18)
    v397 = _a((v393 ^ R(v390, 10)) + v57)
    v398 = _a((v395 ^ R(v389, 8)) + v19)
    v399 = _a(v396 + v17 + v394)
    v400 = _a(v5 + (v394 ^ R(v391, 55)) + 11)
    v401 = _a(v393 + v20 + v398)
    v402 = _a(v395 + v8 + v397)
    v403 = v399 ^ R(v396, 25)
    v404 = _a(v90 + v392 + v400)
    v405 = v401 ^ R(v398, 34)
    v406 = v402 ^ R(v397, 30)
    v407 = v404 ^ R(v400, 40)
    v408 = _a(v403 + v401)
    v409 = _a(v399 + v405)
    v410 = _a(v404 + v406)
    v411 = v408 ^ R(v403, 51)
    v412 = _a(v407 + v402)
    v413 = v409 ^ R(v405, 47)
    v414 = v410 ^ R(v406, 54)
    v415 = v412 ^ R(v407, 14)
    v416 = _a(v412 + v411)
    v417 = _a(v410 + v413)
    v418 = _a(v414 + v409)
    v419 = v416 ^ R(v411, 39)
    v420 = _a(v415 + v408)
    v421 = v417 ^ R(v413, 35)
    v422 = v418 ^ R(v414, 25)
    v423 = v420 ^ R(v415, 21)
    v424 = _a(v419 + v417)
    v425 = _a(v420 + v422)
    v426 = _a(v423 + v418)
    v427 = _a(v416 + v421)
    v428 = _a((v424 ^ R(v419, 56)) + v20)
    v429 = _a((v425 ^ R(v422, 8)) + v90)
    v430 = _a((v427 ^ R(v421, 42)) + v8)
    v431 = _a(v428 + v18 + v426)
    v432 = _a(v6 + (v426 ^ R(v423, 29)) + 12)
    v433 = _a(v425 + v19 + v430)
    v434 = _a(v427 + v7 + v429)
    v435 = v431 ^ R(v428, 18)
    v436 = _a(v123 + v424 + v432)
    v437 = v433 ^ R(v430, 28)
    v438 = v434 ^ R(v429, 45)
    v439 = v436 ^ R(v432, 27)
    v440 = _a(v435 + v433)
    v441 = _a(v431 + v437)
    v442 = _a(v436 + v438)
    v443 = _a(v435 + v433) ^ R(v435, 31)
    v444 = _a(v439 + v434)
    v445 = v441 ^ R(v437, 22)
    v446 = v442 ^ R(v438, 50)
    v447 = _a(v439 + v434) ^ R(v439, 37)
    v448 = _a(v444 + v443)
    v449 = _a(v442 + v445)
    v450 = _a(v446 + v441)
    v451 = v448 ^ R(v443, 47)
    v452 = _a(v447 + v440)
    v453 = v449 ^ R(v445, 15)
    v454 = v450 ^ R(v446, 28)
    v455 = v452 ^ R(v447, 25)
    v456 = _a(v451 + v449)
    v457 = _a(v448 + v453)
    v458 = _a(v452 + v454)
    v459 = _a(v455 + v450)
    v460 = _a((v456 ^ R(v451, 20)) + v19)
    v461 = _a((v457 ^ R(v453, 8)) + v7)
    v462 = _a((v458 ^ R(v454, 10)) + v123)
    v463 = _a(v17 + (v459 ^ R(v455, 55)))
    v464 = _a(v458 + v8 + v461)
    v465 = _a(v460 + v20 + v459)
    v466 = _a(v463 + 13)
    v467 = v464 ^ R(v461, 34)
    v468 = _a(v457 + v43 + v462)
    v469 = v465 ^ R(v460, 25)
    v470 = _a(v157 + v456 + v466)
    v471 = v468 ^ R(v462, 30)
    v472 = _a(v465 + v467)
    v473 = v470 ^ R(v466, 40)
    v474 = _a(v469 + v464)
    v475 = _a(v470 + v471)
    v476 = v472 ^ R(v467, 47)
    v477 = v474 ^ R(v469, 51)
    v478 = _a(v473 + v468)
    v479 = v475 ^ R(v471, 54)
    v480 = _a(v473 + v468) ^ R(v473, 14)
    v481 = _a(v478 + v477)
    v482 = _a(v475 + v476)
    v483 = _a(v479 + v472)
    v484 = v481 ^ R(v477, 39)
    v485 = _a(v480 + v474)
    v486 = v482 ^ R(v476, 35)
    v487 = v483 ^ R(v479, 25)
    v488 = v485 ^ R(v480, 21)
    v489 = _a(v484 + v482)
    v490 = _a(v481 + v486)
    v491 = _a(v485 + v487)
    v492 = _a(v488 + v483)
    v493 = _a((v489 ^ R(v484, 56)) + v8)
    v494 = _a((v490 ^ R(v486, 42)) + v43)
    v495 = _a((v491 ^ R(v487, 8)) + v157)
    v496 = _a(v18 + (v492 ^ R(v488, 29)))
    v497 = _a(v491 + v7 + v494)
    v498 = _a(v493 + v19 + v492)
    v496 = _a(v496 + 14)
    v499 = v497 ^ R(v494, 28)
    v500 = _a(v490 + v5 + v495)
    v501 = v498 ^ R(v493, 18)
    v502 = _a(v191 + v489 + v496)
    v503 = v500 ^ R(v495, 45)
    v504 = _a(v498 + v499)
    v505 = v502 ^ R(v496, 27)
    v506 = _a(v501 + v497)
    v507 = _a(v502 + v503)
    v508 = v504 ^ R(v499, 22)
    v509 = v506 ^ R(v501, 31)
    v510 = _a(v505 + v500)
    v511 = v507 ^ R(v503, 50)
    v512 = _a(v505 + v500) ^ R(v505, 37)
    v513 = _a(v510 + v509)
    v514 = _a(v507 + v508)
    v515 = _a(v511 + v504)
    v516 = v513 ^ R(v509, 47)
    v517 = _a(v512 + v506)
    v518 = v514 ^ R(v508, 15)
    v519 = v515 ^ R(v511, 28)
    v520 = v517 ^ R(v512, 25)
    v521 = _a(v516 + v514)
    v522 = _a(v513 + v518)
    v523 = _a(v517 + v519)
    v524 = _a(v520 + v515)
    v525 = _a((v521 ^ R(v516, 20)) + v7)
    v526 = _a((v522 ^ R(v518, 8)) + v5)
    v527 = _a((v523 ^ R(v519, 10)) + v191)
    v528 = _a(v20 + (v524 ^ R(v520, 55)))
    v529 = _a(v523 + v43 + v526)
    v530 = _a(v525 + v8 + v524)
    v528 = _a(v528 + 15)
    v531 = v529 ^ R(v526, 34)
    v532 = _a(v522 + v6 + v527)
    v533 = v530 ^ R(v525, 25)
    v534 = _a(v226 + v521 + v528)
    v535 = v532 ^ R(v527, 30)
    v536 = _a(v530 + v531)
    v537 = v534 ^ R(v528, 40)
    v538 = _a(v533 + v529)
    v539 = _a(v534 + v535)
    v540 = v536 ^ R(v531, 47)
    v541 = v538 ^ R(v533, 51)
    v542 = _a(v537 + v532)
    v543 = v539 ^ R(v535, 54)
    v544 = _a(v537 + v532) ^ R(v537, 14)
    v545 = _a(v542 + v541)
    v546 = _a(v539 + v540)
    v547 = _a(v543 + v536)
    v548 = v545 ^ R(v541, 39)
    v549 = _a(v544 + v538)
    v550 = v546 ^ R(v540, 35)
    v551 = v547 ^ R(v543, 25)
    v552 = v549 ^ R(v544, 21)
    v553 = _a(v548 + v546)
    v554 = _a(v549 + v551)
    v555 = _a(v552 + v547)
    v556 = _a(v545 + v550)
    v557 = v555 ^ R(v552, 29)
    v558 = _a((v553 ^ R(v548, 56)) + v43)
    v559 = _a((v554 ^ R(v551, 8)) + v226)
    v560 = _a((v556 ^ R(v550, 42)) + v6)
    v561 = _a(v558 + v7 + v555)
    v562 = _a(v19 + v557 + 16)
    v563 = _a(v554 + v5 + v560)
    v564 = v561 ^ R(v558, 18)
    v565 = _a(v261 + v553 + v562)
    v566 = v563 ^ R(v560, 28)
    v567 = _a(v556 + v17 + v559)
    v568 = v565 ^ R(v562, 27)
    v569 = _a(v564 + v563)
    v570 = v567 ^ R(v559, 45)
    v571 = _a(v561 + v566)
    v572 = _a(v564 + v563) ^ R(v564, 31)
    v573 = _a(v568 + v567)
    v574 = _a(v565 + v570)
    v575 = v571 ^ R(v566, 22)
    v576 = _a(v568 + v567) ^ R(v568, 37)
    v577 = _a(v573 + v572)
    v578 = v574 ^ R(v570, 50)
    v579 = _a(v574 + v575)
    v580 = v577 ^ R(v572, 47)
    v581 = _a(v576 + v569)
    v582 = v579 ^ R(v575, 15)
    v583 = _a(v578 + v571)
    v584 = v581 ^ R(v576, 25)
    v585 = _a(v580 + v579)
    v586 = v583 ^ R(v578, 28)
    v587 = _a(v584 + v583)
    v588 = _a(v577 + v582)
    v589 = _a((v585 ^ R(v580, 20)) + v5)
    v590 = _a(v581 + v586)
    v591 = v590 ^ R(v586, 10)
    v592 = _a((v588 ^ R(v582, 8)) + v17)
    v593 = _a(v589 + v43 + v587)
    v594 = _a(v8 + (v587 ^ R(v584, 55)) + 17)
    v595 = _a(v590 + v6 + v592)
    v596 = _a(v591 + v261)
    v597 = v593 ^ R(v589, 25)
    v598 = _a(v24 + v585 + v594)
    v599 = v595 ^ R(v592, 34)
    v600 = _a(v588 + v18 + v596)
    v601 = v598 ^ R(v594, 40)
    v602 = _a(v597 + v595)
    v603 = v600 ^ R(v596, 30)
    v604 = _a(v593 + v599)
    v605 = _a(v597 + v595) ^ R(v597, 51)
    v606 = _a(v601 + v600)
    v607 = _a(v598 + v603)
    v608 = v604 ^ R(v599, 47)
    v609 = _a(v601 + v600) ^ R(v601, 14)
    v610 = _a(v606 + v605)
    v611 = v607 ^ R(v603, 54)
    v612 = _a(v607 + v608)
    v613 = v610 ^ R(v605, 39)
    v614 = _a(v609 + v602)
    v615 = v612 ^ R(v608, 35)
    v616 = _a(v611 + v604)
    v617 = v614 ^ R(v609, 21)
    v618 = _a(v613 + v612)
    v619 = v616 ^ R(v611, 25)
    v620 = _a(v610 + v615)
    v621 = _a(v617 + v616)
    v622 = _a(v614 + v619)
    res0 = v622 ^ R(v619, 8)
    a3 = [0] * 8
    a3[0] = _a(v621 + v5)
    a3[1] = _a((v618 ^ R(v613, 56)) + v6)
    a3[2] = _a(v622 + v17)
    a3[3] = _a((v620 ^ R(v615, 42)) + v18)
    a3[4] = _a(v620 + v20)
    a3[5] = _a(res0 + v24)
    a3[6] = _a(v23 + v618)
    a3[7] = _a(v7 + (v621 ^ R(v617, 29)) + 18)
    return a3


def arx_body(state: list[int], msg: bytes) -> bytes:
    """N 块独立压缩：消息按 64B 分块，每块用同一 state 压缩。
    输入必须是 64 的整数倍（调用方负责补零）。state 块间不变、无回写。"""
    if len(msg) % 64 != 0:
        raise ValueError("arx_body 输入必须是 64 字节的整数倍")
    body = bytearray()
    for b in range(len(msg) // 64):
        words = list(struct.unpack_from("<8Q", msg, b * 64))
        for w in arx_block(state, words):
            body += w.to_bytes(8, "little")
    return bytes(body)


class Node:
    __slots__ = ("kind", "a", "b", "val")

    def __init__(self, kind, a=None, b=None, val=None):
        self.kind = kind      # 'msg' | 'add' | 'xor' | 'ror'
        self.a = a            # 操作数（Node 或 int）
        self.b = b            # add/xor: 另一操作数; ror: 移位量(int)
        self.val = val        # 已知值 or None

    # 运算符重载：任一侧为 Node 即产生 DAG 节点；纯 int 走 int 路径（常量折叠）
    def __add__(self, o):
        return Node("add", self, o)

    def __radd__(self, o):
        return Node("add", o, self)

    def __xor__(self, o):
        return Node("xor", self, o)

    def __rxor__(self, o):
        return Node("xor", o, self)


def _rol(x, r):
    return ((x << r) | (x >> (64 - r))) & MASK64


def _ror(x, r):
    return ((x >> r) | (x << (64 - r))) & MASK64


def _build_symbolic(state):
    """符号执行 arx_block，构建 DAG。带 hash-consing（公共子表达式合并）：

    反编译源码里有重复子表达式，例如
        v440 = _a(v435 + v433)
        v443 = _a(v435 + v433) ^ R(v435, 31)
    若不合并，v443 里的 (v435+v433) 是独立新节点，传播无法识别它 == v440，
    于是"两未知数之和"卡死。合并后 v443 = v440 ^ ror(v435,31)，v440 已知即可解出 v435。
    这是纯传播能否完整逆向的关键。
    """
    cache = {}

    def key(x):
        return id(x) if isinstance(x, Node) else ("c", x & MASK64)

    def mk(kind, a, b):
        k = (kind, key(a), b if kind == "ror" else key(b))
        n = cache.get(k)
        if n is None:
            n = Node(kind, a, b)
            cache[k] = n
        return n

    def h_add(self, o):
        return mk("add", self, o)

    def h_radd(self, o):
        return mk("add", o, self)

    def h_xor(self, o):
        return mk("xor", self, o)

    def h_rxor(self, o):
        return mk("xor", o, self)

    def h_ror(x, r):
        return mk("ror", x, r % 64) if isinstance(x, Node) else _ror(x, r)

    def h_a(x):
        return x if isinstance(x, Node) else (x & MASK64)

    orig = (Node.__add__, Node.__radd__, Node.__xor__, Node.__rxor__)
    Node.__add__, Node.__radd__ = h_add, h_radd
    Node.__xor__, Node.__rxor__ = h_xor, h_rxor
    try:
        src = inspect.getsource(arx_block).replace("return a3", "return locals()")
        g = {"ror64": h_ror, "_a": h_a, "Node": Node, "list": list, "int": int}
        exec(src, g)
        msg = [Node("msg") for _ in range(8)]
        loc = g["arx_block"](state, msg)
    finally:
        Node.__add__, Node.__radd__, Node.__xor__, Node.__rxor__ = orig
    vmap = {k: v for k, v in loc.items() if isinstance(v, Node)}
    return vmap, msg, loc["a3"]


def _static_layout():
    """raw[i]=(lhs,[refs]) 按执行序；含 a3/res0 尾部读取的 lastuse。"""
    src = inspect.getsource(arx_block)
    varre = re.compile(r"\bv\d+\b")
    raw, tail = [], []
    for ln in src.split("\n"):
        s = ln.strip()
        m = re.match(r"(v\d+)\s*=\s*(.+)", s)
        if m:
            raw.append((m.group(1), varre.findall(m.group(2))))
        elif re.match(r"(a3\[\d+\]|res0)\s*=", s):
            tail.extend(varre.findall(s.split("=", 1)[1]))
    defpos = {lhs: i for i, (lhs, _) in enumerate(raw)}
    lastuse = {}
    for i, (_, refs) in enumerate(raw):
        for r in refs:
            lastuse[r] = i
    n = len(raw)
    for r in tail:
        lastuse[r] = n
    return raw, defpos, lastuse


def _cone(out_nodes, in_ids):
    nodes, seen = [], set()

    def collect(nd):
        if not isinstance(nd, Node) or id(nd) in seen:
            return
        seen.add(id(nd))
        nodes.append(nd)
        if id(nd) in in_ids:
            return
        collect(nd.a)
        if nd.kind != "ror":
            collect(nd.b)

    for n in out_nodes:
        collect(n)
    return nodes


def _propagate(out_nodes, out_vals, in_ids):
    nodes = _cone(out_nodes, in_ids)
    for n in nodes:
        n.val = None
    for n, v in zip(out_nodes, out_vals):
        n.val = v & MASK64

    def kv(x):
        return x.val if isinstance(x, Node) else (x & MASK64)

    changed = True
    while changed:
        changed = False
        for n in nodes:
            if n.kind == "msg" or id(n) in in_ids:
                continue
            if n.kind == "ror":
                av = kv(n.a)
                if n.val is not None and av is None:
                    n.a.val = _rol(n.val, n.b); changed = True
                elif n.val is None and av is not None:
                    n.val = _ror(av, n.b); changed = True
                continue
            av, bv = kv(n.a), kv(n.b)
            if n.val is None and av is not None and bv is not None:
                n.val = ((av + bv) & MASK64) if n.kind == "add" else (av ^ bv)
                changed = True
            elif n.val is not None:
                if av is not None and bv is None and isinstance(n.b, Node):
                    n.b.val = ((n.val - av) & MASK64) if n.kind == "add" else (n.val ^ av)
                    changed = True
                elif bv is not None and av is None and isinstance(n.a, Node):
                    n.a.val = ((n.val - bv) & MASK64) if n.kind == "add" else (n.val ^ bv)
                    changed = True
    return nodes


class ARXBlockInverter:
    def __init__(self, state):
        self.state = state
        self.vmap, self.msg_nodes, self.a3_nodes = _build_symbolic(state)
        raw, self.defpos, self.lastuse = _static_layout()
        self.lane_names = set(self.vmap)
        # 轮常数 (+1..+18) 位置 -> 分块
        const_at = {}
        idx = 0
        src = inspect.getsource(arx_block)
        for ln in src.split("\n"):
            m = re.match(r"(v\d+)\s*=\s*(.+)", ln.strip())
            if not m:
                continue
            for mm in re.finditer(r"\+\s*(\d+)\)", m.group(2)):
                k = int(mm.group(1))
                if 1 <= k <= 18:
                    const_at.setdefault(k, idx)
            idx += 1
        cpos = [const_at[k] for k in sorted(const_at)]
        edges = [-1] + cpos + [len(raw) - 1]
        # 每块的 IN lane 集（8 个）——即轮边界
        self.block_ins = []
        for bi in range(len(edges) - 1):
            lo, hi = edges[bi] + 1, edges[bi + 1]
            reads = set()
            for i in range(lo, hi + 1):
                reads.update(raw[i][1])
            IN = sorted({r for r in reads if r in self.lane_names
                         and self.defpos.get(r, 1 << 60) < lo},
                        key=lambda x: self.defpos[x])
            self.block_ins.append(IN)
        # 轮边界序列（从 a3 端到 msg 端）：block17.IN, block16.IN, ..., block1.IN
        # block0.IN 为空(=msg)。用非空 IN 且按位置降序。
        seq = [IN for IN in self.block_ins if len(IN) == 8]
        seq.sort(key=lambda IN: -min(self.defpos[n] for n in IN))
        self.boundaries = seq

    def invert(self, out_words):
        cur_nodes = list(self.a3_nodes)
        cur_vals = list(out_words)
        for IN in self.boundaries:
            vals = self._segment(cur_nodes, cur_vals, IN)
            cur_nodes = [self.vmap[n] for n in IN]
            cur_vals = vals
        # 最后一段：当前边界 -> msg
        return self._segment(cur_nodes, cur_vals, None)

    def _segment(self, out_nodes, out_vals, in_names):
        """out(已知) -> 目标(in_names 或 msg)。纯局部约束传播。"""
        if in_names is None:
            targets = self.msg_nodes
        else:
            targets = [self.vmap[n] for n in in_names]
        in_ids = {id(t) for t in targets}
        _propagate(out_nodes, out_vals, in_ids)
        if all(t.val is not None for t in targets):
            return [t.val for t in targets]
        raise ValueError("ARX 逆推传播不完整：该分块存在无法恢复的中间量")

