// Copyright The OpenTelemetry Authors
// SPDX-License-Identifier: Apache-2.0
#include <common/http_types.h>
SEC("socket") int detect(struct __sk_buff *skb) {
    unsigned char buf[MIN_HTTP_SIZE] = {};
    if (bpf_skb_load_bytes(skb, 0, buf, sizeof(buf)) < 0) return 0;
    return is_http_request_buf(buf);
}
char LICENSE[] SEC("license") = "Dual MIT/GPL";
