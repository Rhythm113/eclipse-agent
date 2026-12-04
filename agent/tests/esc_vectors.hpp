/*
 * Eclipse - Security Operations Center
 * Author: Rhythm113
 *
 * Secure channel test vectors (docs/PROTOCOL.md section 6), written by
 * `go test ./internal/esc -run TestVectors -update` in server/. Do not edit.
 * The client random is the X25519 secret then the nonce of M1, the server
 * random the same for M2.
 */

#pragma once

namespace eclipse::esc_vectors {

inline constexpr const char* kServerSeed =
    "1111111111111111111111111111111111111111111111111111111111111111";
inline constexpr const char* kAgentSeed =
    "2222222222222222222222222222222222222222222222222222222222222222";
inline constexpr const char* kServerLinkKey =
    "ed25519:0EqyMnQrtKs6E2i9RhXk5tAiSrcaAWuvhSCjMsl3hzc";
inline constexpr const char* kAgentLinkKey =
    "ed25519:oJql9HpnWYAv+VX43C0qFKXJnSO+l/hkEn/5ODRVpPA";
inline constexpr const char* kAgentId =
    "00112233445566778899aabbccddeeff";
inline constexpr const char* kClientRandom =
    "101112131415161718191a1b1c1d1e1f202122232425262728292a2b2c2d2e2f303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f";
inline constexpr const char* kServerRandom =
    "808182838485868788898a8b8c8d8e8f909192939495969798999a9b9c9d9e9fa0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebf";
inline constexpr const char* kM1 =
    "4553433101d89e3bad79437dbed9f843418304f460ff05c7fe81fe4a9577a804cb9367ff66303132333435363738393a3b3c3d3e3f404142434445464748494a4b4c4d4e4f";
inline constexpr const char* kM2 =
    "4553433101493e82fc74464a59268817623d2053c5eb8e2cc4a988b4fee179ec6b010d531da0a1a2a3a4a5a6a7a8a9aaabacadaeafb0b1b2b3b4b5b6b7b8b9babbbcbdbebfd04ab232742bb4ab3a1368bd4615e4e6d0224ab71a016baf8520a332c9778737ee7ad55e1f2ebb6b9719cf8c7619afe24023f1ec365ab8d7bf4ab8bc5b57c39a19d867d8020bde8cd52f017e1f82de25bedcb1fb6ebddfc886202baf4f857800";
inline constexpr const char* kM3Record =
    "015cde4a599d565826c78dd993a5e339807a3b2d8929215fab153541f7113f90424c734247feff220f5ffa8a3e60f62f9cd4b4f28e6b42aa0b501bfad3c96498be05a0f4dd15f22f78ba48ff5ede66c4bdd8f3d54243979465fe319a0842639d2d450da4e9e34104a745d8439c7b42178eb9c6c516fa89733b1f64f46f2e8f750d";
inline constexpr const char* kKeyC =
    "65d7c0c6d052afc2425bfeef7124092d2ac5548a7218163877718104c6072c08";
inline constexpr const char* kKeyS =
    "ff5550ee6716d1a2cad8959c1120a4c63af627a70fc8b49d89c9f577f1b6d22a";
inline constexpr const char* kS2CPlain =
    "73657276657220746f206167656e74";
inline constexpr const char* kS2CRecord0 =
    "30b90ee9fae540b8f35d60d29643bcb9111497946fb45dd6d8a264f06cc49f";
inline constexpr const char* kC2SPlain =
    "6167656e7420746f20736572766572";
inline constexpr const char* kC2SRecord1 =
    "05d18d1c2912058182a360c7a1075a02d1ddafede437249310c8eda1fd2550";

}
