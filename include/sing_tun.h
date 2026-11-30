#ifndef SING_TUN_H
#define SING_TUN_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct SingTunHandle SingTunHandle;
typedef struct SingStackHandle SingStackHandle;
typedef struct SingMonitorHandle SingMonitorHandle;

typedef enum SingTunResult {
    SING_TUN_OK = 0,
    SING_TUN_ERR_INVALID_ARG = -1,
    SING_TUN_ERR_IO = -2,
    SING_TUN_ERR_UNSUPPORTED = -3,
    SING_TUN_ERR_CLOSED = -4,
    SING_TUN_ERR_CONFLICT = -5,
    SING_TUN_ERR_OTHER = -99,
} SingTunResult;

typedef enum SingMemoryPressure {
    SING_MEMORY_PRESSURE_NONE = 0,
    SING_MEMORY_PRESSURE_WARNING = 1,
    SING_MEMORY_PRESSURE_CRITICAL = 2,
} SingMemoryPressure;

typedef struct SingTunCConfig {
    const char *name;
    const char *inet4_prefix;
    const char *inet6_prefix;
    uint32_t mtu;
    bool auto_route;
    bool strict_route;
    bool gso;
    bool multi_queue;
    int32_t file_descriptor;
} SingTunCConfig;

typedef struct SingStackCConfig {
    const char *stack_name;
    const char *tcp_congestion_control;
    uint64_t udp_timeout_ms;
    uint64_t icmp_timeout_ms;
    uint8_t udp_mapping;
    uint8_t udp_filtering;
    uint32_t udp_nat_max;
    bool include_all_networks;
} SingStackCConfig;

/* Version & Diagnostics */
const char *sing_tun_version(void);
uint16_t sing_tun_checksum(const uint8_t *data, size_t len, uint16_t initial);

/* Memory / Native TUN Lifecycle */
int32_t sing_tun_open_memory(uint32_t mtu, SingTunHandle **out_tun);
int32_t sing_tun_open_native(const SingTunCConfig *config, SingTunHandle **out_tun);
int32_t sing_tun_start(SingTunHandle *tun);
int32_t sing_tun_write_packet(SingTunHandle *tun, const uint8_t *packet, size_t len);
int32_t sing_tun_close(SingTunHandle *tun);
void sing_tun_free(SingTunHandle *tun);

/* Stack Lifecycle ("go", "gvisor", "mixed", "system") */
int32_t sing_stack_new(
    SingTunHandle *tun,
    const SingTunCConfig *tun_config,
    const SingStackCConfig *stack_config,
    SingStackHandle **out_stack
);
int32_t sing_stack_start(SingStackHandle *stack);
void sing_stack_reset_network(SingStackHandle *stack);
int32_t sing_stack_close(SingStackHandle *stack);
void sing_stack_free(SingStackHandle *stack);

/* Host Leftover Cleanup */
void sing_tun_cleanup_leftovers(
    int32_t iproute2_rule_index,
    int32_t fallback_rule_index,
    bool auto_redirect_mark_mode,
    uint32_t tproxy_mark,
    const char *table_name
);

#ifdef __cplusplus
}
#endif

#endif /* SING_TUN_H */
