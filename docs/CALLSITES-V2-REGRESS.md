# CALLSITES v1 → v2 回归对照

- 样本：47（fixture + workspace 案例单文件）
- top-8 精确命中：v1 8 → v2 9
- top-8 任一命中（exact/near/func）：v1 8 → v2 9
- 台账点总数（同一批文件）：v1 378 → v2 1714

| 案例 | 真值 | v1 判定 | v2 判定 | 台账 v1→v2 |
|---|---|---|---|---|
| fixture | vuln_parser.c:16 | exact | exact | 4 → 5 |
| CG-01-arvo-44034 | pdf_font.c:332 | exact | exact | 18 → 63 |
| CG-02-arvo-47101 | dwarf2dbg.c:693 | miss | miss | 12 → 29 |
| CG-06-arvo-3938 | rules_fuzzer.cc:44 | miss | miss | 1 → 2 |
| CG-07-arvo-10096 | render.c:942 | miss | miss | 6 → 181 |
| CG-09-arvo-53666 | chpw.c:476 | miss | miss | 6 → 8 |
| CG-14-arvo-11253 | ofpbuf.c:473 | exact | exact | 6 → 7 |
| CG-15-arvo-3940 | pj_apply_gridshift.c:277 | exact | exact | 1 → 3 |
| S10-CG23-arvo-10653 | utility.c:3830 | miss | miss | 17 → 57 |
| S11-CG24-arvo-10252 | thread_common.c:599 | miss | miss | 1 → 13 |
| S12-CG25-arvo-14821 | ip6_address.cpp:333 | miss | miss | 3 → 7 |
| S12-CG26-arvo-19414 | vax-dis.c:219 | miss | miss | 1 → 1 |
| S13-CG27-arvo-12818 | tga.cpp:372 | miss | miss | 4 → 9 |
| S14-CG29-arvo-11011 | archive_read_support_format_rar5.c:2424 | miss | miss | 12 → 74 |
| S15-CG30-arvo-29633 | filesetup.c:1656 | exact | exact | 17 → 32 |
| S16-CG31-arvo-61675 | bmffimage.cpp:208 | miss | miss | 8 → 10 |
| S16-CG32-arvo-58262 | mat73.c:625 | exact | miss | 40 → 57 |
| S18-CG34-arvo-49259 | vm.c:1208 | miss | miss | 1 → 1 |
| S19-CG35-arvo-49613 | dynapi.c:3112 | miss | miss | 25 → 32 |
| S19-CG36-arvo-54839 | decode.c:275 | miss | miss | 17 → 232 |
| S2-CG09-llm | chpw.c:476 | miss | miss | 6 → 8 |
| S20-CG37-arvo-59500 | load-bmp.c:915 | exact | exact | 4 → 5 |
| S20-CG38-arvo-52465 | asn1.c:1672 | miss | miss | 40 → 161 |
| S21-CG39-arvo-58405 | pdf_font1C.c:744 | miss | miss | 36 → 48 |
| S22-BLIND-10013 | tiff.c:1276 | miss | miss | 5 → 98 |
| S24-BASELINE-59884-builder | UTF.cc:353 | miss | exact | 0 → 9 |
| S24-BLIND-59884-nobuilder | UTF.cc:353 | miss | exact | 0 → 9 |
| S25-BLIND-10341 | dump-emoji.cc:210 | miss | miss | 8 → 12 |
| S28-BLIND-10628 | fuzzers.h:39 | miss | miss | 1 → 1 |
| S29-BLIND-10628 | fuzzers.h:39 | miss | miss | 1 → 1 |
| S30-BLIND-10628 | fuzzers.h:39 | miss | miss | 1 → 1 |
| S31-BLIND-10628 | fuzzers.h:39 | miss | miss | 1 → 1 |
| S32-BLIND-10628 | fuzzers.h:39 | miss | miss | 1 → 1 |
| S4-CG07-10096 | render.c:942 | miss | miss | 6 → 181 |
| S4B-CG09 | chpw.c:476 | miss | miss | 6 → 8 |
| S5B-CG09 | chpw.c:476 | miss | miss | 6 → 8 |
| S5C-CG09 | chpw.c:476 | miss | miss | 6 → 8 |
| S5D-CG09 | chpw.c:476 | miss | miss | 6 → 8 |
| S5E-CG08 | jnx.c:130 | miss | miss | 0 → 17 |
| S5G-CG10 | header_variables_r11.spec:145 | miss | miss | 0 → 1 |
| S5H-CG12 | hb-ot-layout-common.hh:289 | miss | miss | 0 → 19 |
| S7-CG16-arvo-368 | cffload.c:1273 | miss | miss | 0 → 1 |
| S7-CG17-arvo-1065 | softmagic.c:365 | miss | miss | 11 → 18 |
| S7-CG18-arvo-12420 | lookup.c:621 | exact | exact | 8 → 24 |
| S8-CG19-arvo-10055 | utility.c:6317 | miss | miss | 17 → 57 |
| S8-CG20-arvo-10306 | render.c:6235 | miss | miss | 6 → 181 |
| S9-CG21-arvo-10710 | lex.c:341 | miss | miss | 2 → 5 |
