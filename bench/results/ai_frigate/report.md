# TriBOM verification report: `rootfs.tar`

- Declared SBOM: `syft.cdx.json`
- Package manager evidence: **none** (0 packages), 2014 ELF files
- Crypto assets: algorithm=10, certificate=636, library=12, private-key=10, public-key=2
- AI models: 1440, AI runtimes: edgetpu, hailort, onnxruntime, openvino, tensorflow, tensorflow-lite
- Findings: **14309** (critical=10, high=26, medium=6270, low=6567, info=1436) · status confirmed=12869, needs-review=1440
- Runtime: 53.342 s

Status legend: **confirmed** = proven from image evidence; **needs-review** = strong signal, a human must confirm; **unverifiable** = the claim cannot be checked from this artifact.

| Rule | BOM | Count | Title |
|---|---|---:|---|
| `SBOM-LICENSE-MISSING` | SBOM | 6342 | Component declares no license |
| `SBOM-NO-IDENTIFIER` | SBOM | 6240 | Component has neither purl nor CPE: vulnerability matching impossible |
| `AIBOM-UNDECLARED-MODEL` | AIBOM | 1440 | AI model file present but not declared |
| `SBOM-LICENSE-NOT-SPDX` | SBOM | 221 | License is not a valid, current SPDX identifier |
| `CBOM-CERT-EXPIRED` | CBOM | 11 | Certificate expired at analysis time |
| `CBOM-HARDCODED-PRIVATE-KEY` | CBOM | 10 | Private key material shipped inside the image |
| `CBOM-WEAK-SIGNATURE-HASH` | CBOM | 10 | Certificate signed with SHA-1 or MD5 |
| `CBOM-SELF-SIGNED-LEAF` | CBOM | 7 | Self-signed non-CA certificate shipped in the image |
| `CBOM-WEAK-KEY` | CBOM | 7 | Key size below current NIST minimum |
| `CBOM-DEPRECATED-PRIMITIVE` | CBOM | 5 | Deprecated cryptographic primitive compiled in / enabled |
| `SBOM-UNDECLARED-EMBEDDED` | SBOM | 5 | Statically embedded third-party component is not declared |
| `CBOM-UNDECLARED-CRYPTO-LIBRARY` | CBOM | 3 | Cryptographic library present but not declared |
| `SBOM-BINARY-VERSION-MISMATCH` | SBOM | 2 | Version embedded in the binary differs from the declaration |
| `AIBOM-UNDECLARED-RUNTIME` | AIBOM | 1 | AI inference runtime present but not declared |
| `CBOM-ABSENT` | CBOM | 1 | No CBOM declared although the image contains cryptographic assets |
| `CBOM-CERT-EXPIRES-SOON` | CBOM | 1 | Certificate expires within the device support window |
| `CBOM-QUANTUM-VULNERABLE` | CBOM | 1 | Asymmetric primitive is not post-quantum safe (inventory for PQC migration) |
| `SBOM-NO-HASH` | SBOM | 1 | Component declares no cryptographic hash |
| `SBOM-NTIA-SUPPLIER` | SBOM | 1 | NTIA minimum element missing: supplier name |

## CBOM-HARDCODED-PRIVATE-KEY — Private key material shipped inside the image (10)

- **critical / confirmed** `/usr/local/lib/python3.11/dist-packages/future/backports/test/badcert.pem`: Rsa Private Key shipped in the firmware image: every device shares this secret
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/badcert.pem`
- **critical / confirmed** `/usr/local/lib/python3.11/dist-packages/future/backports/test/badcert.pem`: Rsa Private Key shipped in the firmware image: every device shares this secret
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/badcert.pem`
- **critical / confirmed** `/usr/local/lib/python3.11/dist-packages/future/backports/test/badkey.pem`: Rsa Private Key shipped in the firmware image: every device shares this secret
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/badkey.pem`
- **critical / confirmed** `/usr/local/lib/python3.11/dist-packages/future/backports/test/badkey.pem`: Rsa Private Key shipped in the firmware image: every device shares this secret
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/badkey.pem`
- **critical / confirmed** `/usr/local/lib/python3.11/dist-packages/future/backports/test/keycert.passwd.pem`: Rsa Private Key shipped in the firmware image: every device shares this secret
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/keycert.passwd.pem`
- **critical / confirmed** `/usr/local/lib/python3.11/dist-packages/future/backports/test/keycert.pem`: Private Key shipped in the firmware image: every device shares this secret
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/keycert.pem`
- **critical / confirmed** `/usr/local/lib/python3.11/dist-packages/future/backports/test/keycert2.pem`: Private Key shipped in the firmware image: every device shares this secret
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/keycert2.pem`
- **critical / confirmed** `/usr/local/lib/python3.11/dist-packages/future/backports/test/ssl_key.passwd.pem`: Rsa Private Key shipped in the firmware image: every device shares this secret
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/ssl_key.passwd.pem`
- **critical / confirmed** `/usr/local/lib/python3.11/dist-packages/future/backports/test/ssl_key.pem`: Private Key shipped in the firmware image: every device shares this secret
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/ssl_key.pem`
- **critical / confirmed** `/usr/local/lib/python3.11/dist-packages/google/oauth2/__pycache__/gdch_credentials.cpython-311.pyc`: Ec Private Key shipped in the firmware image: every device shares this secret
  - evidence: `/usr/local/lib/python3.11/dist-packages/google/oauth2/__pycache__/gdch_credentials.cpython-311.pyc`

## AIBOM-UNDECLARED-MODEL — AI model file present but not declared (1440)

- **high / confirmed** `/cpu_audio_model.tflite`: tflite model /cpu_audio_model.tflite (4,126,810 bytes) is not declared in any BOM
  - evidence: `/cpu_audio_model.tflite sha256=10c95ea3eb9a7bb4cb8bddf6feb023250381008177ac162ce169694d05c317de`
- **high / confirmed** `/cpu_model.tflite`: tflite model /cpu_model.tflite (4,281,768 bytes) is not declared in any BOM
  - evidence: `/cpu_model.tflite sha256=90bb33a634e041914cc1819aa5df99818e6c396c4d2db952c0fd7a9cffc4724f`
- **high / confirmed** `/edgetpu_model.tflite`: tflite model /edgetpu_model.tflite (5,371,304 bytes) is not declared in any BOM
  - evidence: `/edgetpu_model.tflite sha256=4a2be2bbb614e576d56dcb914fa52752bf0f13411512710d355d97faa1b35641`
- **high / confirmed** `/openvino-model/ssdlite_mobilenet_v2.xml`: openvino-ir model /openvino-model/ssdlite_mobilenet_v2.xml (349,666 bytes) is not declared in any BOM
  - evidence: `/openvino-model/ssdlite_mobilenet_v2.xml sha256=a5b2c514261d5484596179324eb43d0f28e3f35c4a2787d2ffb6fd99d5078da7`
- **high / confirmed** `/usr/local/lib/python3.11/dist-packages/faster_whisper/assets/silero_decoder_v5.onnx`: onnx model /usr/local/lib/python3.11/dist-packages/faster_whisper/assets/silero_decoder_v5.onnx (532,505 bytes) is not declared in any BOM
  - evidence: `/usr/local/lib/python3.11/dist-packages/faster_whisper/assets/silero_decoder_v5.onnx sha256=8c20344f509846a07ccd85827e8857017fae67fabd58689bec1af79e1d488307`
- **high / confirmed** `/usr/local/lib/python3.11/dist-packages/faster_whisper/assets/silero_encoder_v5.onnx`: onnx model /usr/local/lib/python3.11/dist-packages/faster_whisper/assets/silero_encoder_v5.onnx (713,415 bytes) is not declared in any BOM
  - evidence: `/usr/local/lib/python3.11/dist-packages/faster_whisper/assets/silero_encoder_v5.onnx sha256=0e9fc8f56407693d283f99045fb95c2b90fdca3433ce5f83e2c121fb4e615075`
- **info / needs-review** `/usr/local/lib/python3.11/dist-packages/onnx/backend/test/data/light/light_bvlc_alexnet.onnx`: onnx model /usr/local/lib/python3.11/dist-packages/onnx/backend/test/data/light/light_bvlc_alexnet.onnx (3,968 bytes) is not declared in any BOM (library test fixture, not a deployed model)
  - evidence: `/usr/local/lib/python3.11/dist-packages/onnx/backend/test/data/light/light_bvlc_alexnet.onnx sha256=2afa78cef5a88aed9d6e3d63fb92bd330c9177ac150d19189c6b3e7204ba0212`
- **info / needs-review** `/usr/local/lib/python3.11/dist-packages/onnx/backend/test/data/light/light_densenet121.onnx`: onnx model /usr/local/lib/python3.11/dist-packages/onnx/backend/test/data/light/light_densenet121.onnx (214,344 bytes) is not declared in any BOM (library test fixture, not a deployed model)
  - evidence: `/usr/local/lib/python3.11/dist-packages/onnx/backend/test/data/light/light_densenet121.onnx sha256=49ddb5712797d6164f1d864bedaad927de4f3909ad1b4ba390a92c2f8150e9f6`
- **info / needs-review** `/usr/local/lib/python3.11/dist-packages/onnx/backend/test/data/light/light_inception_v1.onnx`: onnx model /usr/local/lib/python3.11/dist-packages/onnx/backend/test/data/light/light_inception_v1.onnx (36,869 bytes) is not declared in any BOM (library test fixture, not a deployed model)
  - evidence: `/usr/local/lib/python3.11/dist-packages/onnx/backend/test/data/light/light_inception_v1.onnx sha256=bb7a0e6c370c709f5615eeef961b43628de13d0009ae4d6f4bfb0d5aea5d8270`
- **info / needs-review** `/usr/local/lib/python3.11/dist-packages/onnx/backend/test/data/light/light_inception_v2.onnx`: onnx model /usr/local/lib/python3.11/dist-packages/onnx/backend/test/data/light/light_inception_v2.onnx (159,024 bytes) is not declared in any BOM (library test fixture, not a deployed model)
  - evidence: `/usr/local/lib/python3.11/dist-packages/onnx/backend/test/data/light/light_inception_v2.onnx sha256=224d77d55b26559a959db627c3f417a623fbf3b3000d25f0939327aa935d933f`
- **info / needs-review** `/usr/local/lib/python3.11/dist-packages/onnx/backend/test/data/light/light_resnet50.onnx`: onnx model /usr/local/lib/python3.11/dist-packages/onnx/backend/test/data/light/light_resnet50.onnx (79,770 bytes) is not declared in any BOM (library test fixture, not a deployed model)
  - evidence: `/usr/local/lib/python3.11/dist-packages/onnx/backend/test/data/light/light_resnet50.onnx sha256=05e77a5c9c9ce0913f549a50d6ebaced5e0ff6817b61e09bae26e4c5bd9055e4`
- **info / needs-review** `/usr/local/lib/python3.11/dist-packages/onnx/backend/test/data/light/light_shufflenet.onnx`: onnx model /usr/local/lib/python3.11/dist-packages/onnx/backend/test/data/light/light_shufflenet.onnx (67,666 bytes) is not declared in any BOM (library test fixture, not a deployed model)
  - evidence: `/usr/local/lib/python3.11/dist-packages/onnx/backend/test/data/light/light_shufflenet.onnx sha256=c6f406d62be36d6b4572542c0950a2abd59f56237068793290680bba89fbafe5`
- … 1428 more in the JSON report

## CBOM-DEPRECATED-PRIMITIVE — Deprecated cryptographic primitive compiled in / enabled (5)

- **high / needs-review** `EXPORT`: EXPORT is compiled into /usr/lib/x86_64-linux-gnu/libgnutls.so.30.34.3, /usr/lib/x86_64-linux-gnu/libssl.so.3: EXPORT-grade cipher suites. Whether it is negotiated depends on runtime configuration
  - evidence: `/usr/lib/x86_64-linux-gnu/libgnutls.so.30.34.3`
  - evidence: `/usr/lib/x86_64-linux-gnu/libssl.so.3`
- **high / needs-review** `NULL-cipher`: NULL-cipher is compiled into /usr/lib/x86_64-linux-gnu/libgnutls.so.30.34.3, /usr/lib/x86_64-linux-gnu/libssl.so.3: NULL cipher suites provide no confidentiality. Whether it is negotiated depends on runtime configuration
  - evidence: `/usr/lib/x86_64-linux-gnu/libgnutls.so.30.34.3`
  - evidence: `/usr/lib/x86_64-linux-gnu/libssl.so.3`
- **high / needs-review** `RC4`: RC4 is compiled into /usr/lib/x86_64-linux-gnu/libgnutls.so.30.34.3, /usr/lib/x86_64-linux-gnu/libssl.so.3: RC4 cipher suites prohibited (RFC 7465). Whether it is negotiated depends on runtime configuration
  - evidence: `/usr/lib/x86_64-linux-gnu/libgnutls.so.30.34.3`
  - evidence: `/usr/lib/x86_64-linux-gnu/libssl.so.3`
- **medium / needs-review** `3DES`: 3DES is compiled into /usr/lib/x86_64-linux-gnu/libgnutls.so.30.34.3, /usr/lib/x86_64-linux-gnu/libssl.so.3: 3DES cipher suites (Sweet32). Whether it is negotiated depends on runtime configuration
  - evidence: `/usr/lib/x86_64-linux-gnu/libgnutls.so.30.34.3`
  - evidence: `/usr/lib/x86_64-linux-gnu/libssl.so.3`
- **low / needs-review** `TLS-CBC-SHA1`: TLS-CBC-SHA1 is compiled into /usr/lib/x86_64-linux-gnu/libgnutls.so.30.34.3, /usr/lib/x86_64-linux-gnu/libssl.so.3: CBC-SHA1 cipher suites (no AEAD). Whether it is negotiated depends on runtime configuration
  - evidence: `/usr/lib/x86_64-linux-gnu/libgnutls.so.30.34.3`
  - evidence: `/usr/lib/x86_64-linux-gnu/libssl.so.3`

## CBOM-UNDECLARED-CRYPTO-LIBRARY — Cryptographic library present but not declared (3)

- **high / confirmed** `gnutls`: gnutls  (shared) in /usr/lib/x86_64-linux-gnu/libgnutls.so.30.34.3 is not declared in the SBOM
  - evidence: `/usr/lib/x86_64-linux-gnu/libgnutls.so.30.34.3`
- **high / confirmed** `nettle`: nettle  (shared) in /usr/lib/x86_64-linux-gnu/libhogweed.so.6.6 is not declared in the SBOM
  - evidence: `/usr/lib/x86_64-linux-gnu/libhogweed.so.6.6`
- **high / confirmed** `nettle`: nettle  (shared) in /usr/lib/x86_64-linux-gnu/libnettle.so.8.6 is not declared in the SBOM
  - evidence: `/usr/lib/x86_64-linux-gnu/libnettle.so.8.6`

## CBOM-WEAK-KEY — Key size below current NIST minimum (7)

- **high / confirmed** `CN=fakehostname,O=Python Software Foundation,L=Castle Anthrax,C=XY`: RSA-1024 certificate key in /usr/local/lib/python3.11/dist-packages/future/backports/test/keycert2.pem
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/keycert2.pem`
- **high / confirmed** `CN=localhost,O=Python Software Foundation,L=Castle Anthrax,C=XY`: RSA-1024 certificate key in /usr/local/lib/python3.11/dist-packages/future/backports/test/keycert.passwd.pem
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/keycert.passwd.pem`
- **high / confirmed** `CN=localhost,O=Python Software Foundation,L=Castle Anthrax,C=XY`: RSA-1024 certificate key in /usr/local/lib/python3.11/dist-packages/future/backports/test/keycert.pem
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/keycert.pem`
- **high / confirmed** `CN=localhost,O=Python Software Foundation,L=Castle Anthrax,C=XY`: RSA-1024 certificate key in /usr/local/lib/python3.11/dist-packages/future/backports/test/ssl_cert.pem
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/ssl_cert.pem`
- **high / confirmed** `CN=projects.developer.nokia.com,OU=BI,O=Nokia,L=Espoo,ST=Espoo,C=FI`: RSA-1024 certificate key in /usr/local/lib/python3.11/dist-packages/future/backports/test/nokia.pem
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/nokia.pem`
- **high / confirmed** `CN=somemachine.python.org,OU=SSL,O=Python Software Foundation,L=Wilmington,ST=Delaware,C=US`: RSA-1024 certificate key in /usr/local/lib/python3.11/dist-packages/future/backports/test/badkey.pem
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/badkey.pem`
- **high / confirmed** `CN=somemachine.python.org,OU=SSL,O=Python Software Foundation,L=Wilmington,ST=Delaware,C=US`: RSA-1024 certificate key in /usr/local/lib/python3.11/dist-packages/future/backports/test/badkey.pem
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/badkey.pem`

## SBOM-BINARY-VERSION-MISMATCH — Version embedded in the binary differs from the declaration (2)

- **high / confirmed** `curl`: /usr/local/lib/python3.11/dist-packages/tensorflow_io_gcs_filesystem/core/python/ops/libtensorflow_io_gcs_filesystem.so embeds curl 8.4.0 but the SBOM declares 7.88.1-10+deb12u15
  - evidence: `/usr/local/lib/python3.11/dist-packages/tensorflow_io_gcs_filesystem/core/python/ops/libtensorflow_io_gcs_filesystem.so: 'libcurl/8.4.0'`
- **high / confirmed** `openssl`: /usr/lib/python3.11/lib-dynload/_hashlib.cpython-311-x86_64-linux-gnu.so embeds openssl 3.0.0 but the SBOM declares 3.0.22-1~deb12u2
  - evidence: `/usr/lib/python3.11/lib-dynload/_hashlib.cpython-311-x86_64-linux-gnu.so: 'OpenSSL 3.0.0 '`

## SBOM-UNDECLARED-EMBEDDED — Statically embedded third-party component is not declared (5)

- **high / confirmed** `zlib`: /usr/lib/x86_64-linux-gnu/libz.so.1.2.13 statically embeds zlib 1.2.13 which the SBOM does not declare
  - evidence: `/usr/lib/x86_64-linux-gnu/libz.so.1.2.13: 'deflate 1.2.13 Copyright'`
  - evidence: `DT_NEEDED: libc.so.6`
- **high / confirmed** `zlib`: /usr/local/lib/python3.11/dist-packages/grpc/_cython/cygrpc.cpython-311-x86_64-linux-gnu.so statically embeds zlib 1.3.2 which the SBOM does not declare
  - evidence: `/usr/local/lib/python3.11/dist-packages/grpc/_cython/cygrpc.cpython-311-x86_64-linux-gnu.so: 'deflate 1.3.2 Copyright'`
  - evidence: `DT_NEEDED: librt.so.1, libpthread.so.0, libstdc++.so.6, libm.so.6, libc.so.6, ld-linux-x86-64.so.2`
- **high / confirmed** `zlib`: /usr/local/lib/python3.11/dist-packages/tensorflow/compiler/tf2xla/ops/_xla_ops.so statically embeds zlib 1.3.1 which the SBOM does not declare
  - evidence: `/usr/local/lib/python3.11/dist-packages/tensorflow/compiler/tf2xla/ops/_xla_ops.so: 'deflate 1.3.1 Copyright'`
  - evidence: `DT_NEEDED: libtensorflow_framework.so.2, libm.so.6, libpthread.so.0, libdl.so.2, libstdc++.so.6, libgcc_s.so.1, libc.so.6, ld-linux-x86-64.so.2`
- **high / confirmed** `zlib`: /usr/local/lib/python3.11/dist-packages/tensorflow/python/framework/lib_native_proto_caster.so statically embeds zlib 1.3.1 which the SBOM does not declare
  - evidence: `/usr/local/lib/python3.11/dist-packages/tensorflow/python/framework/lib_native_proto_caster.so: 'deflate 1.3.1 Copyright'`
  - evidence: `DT_NEEDED: librt.so.1, libpthread.so.0, libm.so.6, libstdc++.so.6, libgcc_s.so.1, libc.so.6, ld-linux-x86-64.so.2`
- **high / confirmed** `zlib`: /usr/local/lib/python3.11/dist-packages/tensorflow_io_gcs_filesystem/core/python/ops/libtensorflow_io_gcs_filesystem.so statically embeds zlib 1.2.13 which the SBOM does not declare
  - evidence: `/usr/local/lib/python3.11/dist-packages/tensorflow_io_gcs_filesystem/core/python/ops/libtensorflow_io_gcs_filesystem.so: 'deflate 1.2.13 Copyright'`
  - evidence: `DT_NEEDED: libtensorflow_framework.so.2, librt.so.1, libpthread.so.0, libdl.so.2, libm.so.6, libstdc++.so.6, libgcc_s.so.1, libc.so.6, ld-linux-x86-64.so.2`

## AIBOM-UNDECLARED-RUNTIME — AI inference runtime present but not declared (1)

- **medium / confirmed** `edgetpu`: edgetpu inference runtime present but not declared
  - evidence: `/usr/lib/x86_64-linux-gnu/libedgetpu.so.1.0`

## CBOM-ABSENT — No CBOM declared although the image contains cryptographic assets (1)

- **medium / confirmed** `bom`: No CBOM was supplied although the image contains 10 algorithm(s), 636 certificate(s), 12 library(s), 10 private-key(s), 2 public-key(s)

## CBOM-CERT-EXPIRED — Certificate expired at analysis time (11)

- **medium / confirmed** `1.2.840.113549.1.9.1=python-dev@python.org,CN=null.python.org\00example.org,OU=Python Core Development,O=Python Software Foundation,L=Beaverton,ST=Oregon,C=US`: expired 2013-08-07 (/usr/local/lib/python3.11/dist-packages/future/backports/test/nullbytecert.pem)
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/nullbytecert.pem`
- **medium / confirmed** `5 trust anchors`: 5 root CA certificates in the trust store are already expired
- **medium / confirmed** `CN=AddTrust External CA Root,OU=AddTrust External TTP Network,O=AddTrust AB,C=SE`: expired 2019-06-24 (/usr/local/lib/python3.11/dist-packages/future/backports/test/sha256.pem)
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/sha256.pem`
- **medium / confirmed** `CN=fakehostname,O=Python Software Foundation,L=Castle Anthrax,C=XY`: expired 2020-10-06 (/usr/local/lib/python3.11/dist-packages/future/backports/test/keycert2.pem)
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/keycert2.pem`
- **medium / confirmed** `CN=localhost,O=Python Software Foundation,L=Castle Anthrax,C=XY`: expired 2020-10-05 (/usr/local/lib/python3.11/dist-packages/future/backports/test/keycert.passwd.pem)
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/keycert.passwd.pem`
- **medium / confirmed** `CN=localhost,O=Python Software Foundation,L=Castle Anthrax,C=XY`: expired 2020-10-05 (/usr/local/lib/python3.11/dist-packages/future/backports/test/keycert.pem)
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/keycert.pem`
- **medium / confirmed** `CN=localhost,O=Python Software Foundation,L=Castle Anthrax,C=XY`: expired 2020-10-05 (/usr/local/lib/python3.11/dist-packages/future/backports/test/ssl_cert.pem)
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/ssl_cert.pem`
- **medium / confirmed** `CN=projects.developer.nokia.com,OU=BI,O=Nokia,L=Espoo,ST=Espoo,C=FI`: expired 2012-09-20 (/usr/local/lib/python3.11/dist-packages/future/backports/test/nokia.pem)
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/nokia.pem`
- **medium / confirmed** `CN=sha256.tbs-internet.com,OU=sha-256 production,OU=0002 440443810,O=TBS INTERNET,STREET=22 rue de Bretagne,L=CAEN,ST=Calvados,2.5.4.17=14000,C=FR`: expired 2014-02-17 (/usr/local/lib/python3.11/dist-packages/future/backports/test/sha256.pem)
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/sha256.pem`
- **medium / confirmed** `CN=somemachine.python.org,OU=SSL,O=Python Software Foundation,L=Wilmington,ST=Delaware,C=US`: expired 2013-02-16 (/usr/local/lib/python3.11/dist-packages/future/backports/test/badkey.pem)
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/badkey.pem`
- **medium / confirmed** `CN=somemachine.python.org,OU=SSL,O=Python Software Foundation,L=Wilmington,ST=Delaware,C=US`: expired 2013-02-16 (/usr/local/lib/python3.11/dist-packages/future/backports/test/badkey.pem)
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/badkey.pem`

## CBOM-SELF-SIGNED-LEAF — Self-signed non-CA certificate shipped in the image (7)

- **medium / confirmed** `1.2.840.113549.1.9.1=python-dev@python.org,CN=null.python.org\00example.org,OU=Python Core Development,O=Python Software Foundation,L=Beaverton,ST=Oregon,C=US`: self-signed end-entity certificate in /usr/local/lib/python3.11/dist-packages/future/backports/test/nullbytecert.pem
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/nullbytecert.pem`
- **medium / confirmed** `CN=fakehostname,O=Python Software Foundation,L=Castle Anthrax,C=XY`: self-signed end-entity certificate in /usr/local/lib/python3.11/dist-packages/future/backports/test/keycert2.pem
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/keycert2.pem`
- **medium / confirmed** `CN=localhost,O=Python Software Foundation,L=Castle Anthrax,C=XY`: self-signed end-entity certificate in /usr/local/lib/python3.11/dist-packages/future/backports/test/keycert.passwd.pem
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/keycert.passwd.pem`
- **medium / confirmed** `CN=localhost,O=Python Software Foundation,L=Castle Anthrax,C=XY`: self-signed end-entity certificate in /usr/local/lib/python3.11/dist-packages/future/backports/test/keycert.pem
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/keycert.pem`
- **medium / confirmed** `CN=localhost,O=Python Software Foundation,L=Castle Anthrax,C=XY`: self-signed end-entity certificate in /usr/local/lib/python3.11/dist-packages/future/backports/test/ssl_cert.pem
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/ssl_cert.pem`
- **medium / confirmed** `CN=somemachine.python.org,OU=SSL,O=Python Software Foundation,L=Wilmington,ST=Delaware,C=US`: self-signed end-entity certificate in /usr/local/lib/python3.11/dist-packages/future/backports/test/badkey.pem
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/badkey.pem`
- **medium / confirmed** `CN=somemachine.python.org,OU=SSL,O=Python Software Foundation,L=Wilmington,ST=Delaware,C=US`: self-signed end-entity certificate in /usr/local/lib/python3.11/dist-packages/future/backports/test/badkey.pem
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/badkey.pem`

## CBOM-WEAK-SIGNATURE-HASH — Certificate signed with SHA-1 or MD5 (10)

- **medium / confirmed** `1.2.840.113549.1.9.1=python-dev@python.org,CN=null.python.org\00example.org,OU=Python Core Development,O=Python Software Foundation,L=Beaverton,ST=Oregon,C=US`: certificate signed with SHA1 in /usr/local/lib/python3.11/dist-packages/future/backports/test/nullbytecert.pem
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/nullbytecert.pem`
- **medium / confirmed** `CN=AddTrust External CA Root,OU=AddTrust External TTP Network,O=AddTrust AB,C=SE`: certificate signed with SHA1 in /usr/local/lib/python3.11/dist-packages/future/backports/test/sha256.pem
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/sha256.pem`
- **medium / confirmed** `CN=fakehostname,O=Python Software Foundation,L=Castle Anthrax,C=XY`: certificate signed with SHA1 in /usr/local/lib/python3.11/dist-packages/future/backports/test/keycert2.pem
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/keycert2.pem`
- **medium / confirmed** `CN=localhost,O=Python Software Foundation,L=Castle Anthrax,C=XY`: certificate signed with SHA1 in /usr/local/lib/python3.11/dist-packages/future/backports/test/keycert.passwd.pem
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/keycert.passwd.pem`
- **medium / confirmed** `CN=localhost,O=Python Software Foundation,L=Castle Anthrax,C=XY`: certificate signed with SHA1 in /usr/local/lib/python3.11/dist-packages/future/backports/test/keycert.pem
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/keycert.pem`
- **medium / confirmed** `CN=localhost,O=Python Software Foundation,L=Castle Anthrax,C=XY`: certificate signed with SHA1 in /usr/local/lib/python3.11/dist-packages/future/backports/test/ssl_cert.pem
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/ssl_cert.pem`
- **medium / confirmed** `CN=projects.developer.nokia.com,OU=BI,O=Nokia,L=Espoo,ST=Espoo,C=FI`: certificate signed with SHA1 in /usr/local/lib/python3.11/dist-packages/future/backports/test/nokia.pem
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/nokia.pem`
- **medium / confirmed** `CN=somemachine.python.org,OU=SSL,O=Python Software Foundation,L=Wilmington,ST=Delaware,C=US`: certificate signed with SHA1 in /usr/local/lib/python3.11/dist-packages/future/backports/test/badkey.pem
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/badkey.pem`
- **medium / confirmed** `CN=somemachine.python.org,OU=SSL,O=Python Software Foundation,L=Wilmington,ST=Delaware,C=US`: certificate signed with SHA1 in /usr/local/lib/python3.11/dist-packages/future/backports/test/badkey.pem
  - evidence: `/usr/local/lib/python3.11/dist-packages/future/backports/test/badkey.pem`
- **info / confirmed** `58 trust anchors`: 58 root CAs carry SHA-1 self-signatures (informational: self-signatures of trust anchors are not verified during path validation)

## SBOM-NO-IDENTIFIER — Component has neither purl nor CPE: vulnerability matching impossible (6240)

- **medium / confirmed** `/etc/OpenCL/vendors/intel.icd`: '/etc/OpenCL/vendors/intel.icd' has neither purl nor CPE, so vulnerability databases cannot be matched
- **medium / confirmed** `/etc/OpenCL/vendors/intel_legacy1.icd`: '/etc/OpenCL/vendors/intel_legacy1.icd' has neither purl nor CPE, so vulnerability databases cannot be matched
- **medium / confirmed** `/etc/adduser.conf`: '/etc/adduser.conf' has neither purl nor CPE, so vulnerability databases cannot be matched
- **medium / confirmed** `/etc/alternatives/README`: '/etc/alternatives/README' has neither purl nor CPE, so vulnerability databases cannot be matched
- **medium / confirmed** `/etc/apt/apt.conf.d/01autoremove`: '/etc/apt/apt.conf.d/01autoremove' has neither purl nor CPE, so vulnerability databases cannot be matched
- **medium / confirmed** `/etc/apt/apt.conf.d/70debconf`: '/etc/apt/apt.conf.d/70debconf' has neither purl nor CPE, so vulnerability databases cannot be matched
- **medium / confirmed** `/etc/apt/trusted.gpg.d/debian-archive-bookworm-automatic.asc`: '/etc/apt/trusted.gpg.d/debian-archive-bookworm-automatic.asc' has neither purl nor CPE, so vulnerability databases cannot be matched
- **medium / confirmed** `/etc/apt/trusted.gpg.d/debian-archive-bookworm-security-automatic.asc`: '/etc/apt/trusted.gpg.d/debian-archive-bookworm-security-automatic.asc' has neither purl nor CPE, so vulnerability databases cannot be matched
- **medium / confirmed** `/etc/apt/trusted.gpg.d/debian-archive-bookworm-stable.asc`: '/etc/apt/trusted.gpg.d/debian-archive-bookworm-stable.asc' has neither purl nor CPE, so vulnerability databases cannot be matched
- **medium / confirmed** `/etc/apt/trusted.gpg.d/debian-archive-bullseye-automatic.asc`: '/etc/apt/trusted.gpg.d/debian-archive-bullseye-automatic.asc' has neither purl nor CPE, so vulnerability databases cannot be matched
- **medium / confirmed** `/etc/apt/trusted.gpg.d/debian-archive-bullseye-security-automatic.asc`: '/etc/apt/trusted.gpg.d/debian-archive-bullseye-security-automatic.asc' has neither purl nor CPE, so vulnerability databases cannot be matched
- **medium / confirmed** `/etc/apt/trusted.gpg.d/debian-archive-bullseye-stable.asc`: '/etc/apt/trusted.gpg.d/debian-archive-bullseye-stable.asc' has neither purl nor CPE, so vulnerability databases cannot be matched
- … 6228 more in the JSON report

## CBOM-CERT-EXPIRES-SOON — Certificate expires within the device support window (1)

- **low / needs-review** `95 trust anchors`: 95 root CAs expire within a 5-year device support window; devices without trust-store updates will lose TLS validation

## SBOM-LICENSE-MISSING — Component declares no license (6342)

- **low / confirmed** `/etc/OpenCL/vendors/intel.icd`: '/etc/OpenCL/vendors/intel.icd' declares no license
- **low / confirmed** `/etc/OpenCL/vendors/intel_legacy1.icd`: '/etc/OpenCL/vendors/intel_legacy1.icd' declares no license
- **low / confirmed** `/etc/adduser.conf`: '/etc/adduser.conf' declares no license
- **low / confirmed** `/etc/alternatives/README`: '/etc/alternatives/README' declares no license
- **low / confirmed** `/etc/apt/apt.conf.d/01autoremove`: '/etc/apt/apt.conf.d/01autoremove' declares no license
- **low / confirmed** `/etc/apt/apt.conf.d/70debconf`: '/etc/apt/apt.conf.d/70debconf' declares no license
- **low / confirmed** `/etc/apt/trusted.gpg.d/debian-archive-bookworm-automatic.asc`: '/etc/apt/trusted.gpg.d/debian-archive-bookworm-automatic.asc' declares no license
- **low / confirmed** `/etc/apt/trusted.gpg.d/debian-archive-bookworm-security-automatic.asc`: '/etc/apt/trusted.gpg.d/debian-archive-bookworm-security-automatic.asc' declares no license
- **low / confirmed** `/etc/apt/trusted.gpg.d/debian-archive-bookworm-stable.asc`: '/etc/apt/trusted.gpg.d/debian-archive-bookworm-stable.asc' declares no license
- **low / confirmed** `/etc/apt/trusted.gpg.d/debian-archive-bullseye-automatic.asc`: '/etc/apt/trusted.gpg.d/debian-archive-bullseye-automatic.asc' declares no license
- **low / confirmed** `/etc/apt/trusted.gpg.d/debian-archive-bullseye-security-automatic.asc`: '/etc/apt/trusted.gpg.d/debian-archive-bullseye-security-automatic.asc' declares no license
- **low / confirmed** `/etc/apt/trusted.gpg.d/debian-archive-bullseye-stable.asc`: '/etc/apt/trusted.gpg.d/debian-archive-bullseye-stable.asc' declares no license
- … 6330 more in the JSON report

## SBOM-LICENSE-NOT-SPDX — License is not a valid, current SPDX identifier (221)

- **low / confirmed** `aiosignal`: Non-SPDX license identifier(s): Apache (unknown), 2.0 (unknown)
- **low / confirmed** `apt`: Non-SPDX license identifier(s): Expat (unknown)
- **low / confirmed** `argcomplete`: Non-SPDX license identifier(s): Apache (unknown), Software (unknown), License (unknown)
- **low / confirmed** `astunparse`: Non-SPDX license identifier(s): BSD (unknown; use BSD-3-Clause)
- **low / confirmed** `autocommand`: Non-SPDX license identifier(s): LGPLv3 (unknown)
- **low / confirmed** `base-files`: Non-SPDX license identifier(s): verbatim (unknown)
- **low / confirmed** `base-passwd`: Non-SPDX license identifier(s): public-domain (unknown)
- **low / confirmed** `bash`: Non-SPDX license identifier(s): GFDL-NIV-1.3 (unknown), MIT-like (unknown), permissive (unknown)
- **low / confirmed** `bsdutils`: Non-SPDX license identifier(s): BSLA (unknown), LGPL (unknown), public-domain (unknown)
- **low / confirmed** `contextlib2`: Non-SPDX license identifier(s): PSF (unknown), License (unknown)
- **low / confirmed** `coreutils`: Non-SPDX license identifier(s): GFDL-NIV-1.3 (unknown)
- **low / confirmed** `dash`: Non-SPDX license identifier(s): public-domain (unknown)
- … 209 more in the JSON report

## SBOM-NO-HASH — Component declares no cryptographic hash (1)

- **low / confirmed** `544 components`: 544/6783 components declare no hash; integrity cannot be checked by consumers

## SBOM-NTIA-SUPPLIER — NTIA minimum element missing: supplier name (1)

- **low / confirmed** `6359 components`: 6359/6783 components have no supplier name

## CBOM-QUANTUM-VULNERABLE — Asymmetric primitive is not post-quantum safe (inventory for PQC migration) (1)

- **info / confirmed** `inventory`: Quantum-vulnerable asymmetric assets: EC=1, ECDSA=196, PKCS#8=3, RSA=445, unknown=3. No post-quantum key exchange found
