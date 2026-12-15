#ifndef GAF_PLUGIN_H
#define GAF_PLUGIN_H

#include <stddef.h>
#include <stdint.h>

#ifdef _WIN32
#define GAF_EXPORT __declspec(dllexport)
#else
#define GAF_EXPORT __attribute__((visibility("default")))
#endif

/* Verdicts returned by gaf_plugin.on_packet */
#define GAF_PASS 0u
#define GAF_DROP 1u
#define GAF_LOG  2u

/* Direction of the packet */
#define GAF_DIR_CLIENT_TO_SERVER 0u
#define GAF_DIR_SERVER_TO_CLIENT 1u

typedef struct gaf_plugin {
    const char *name;
    /* Called when a new flow (TCP connection / UDP session) starts.
       May return a per-flow context pointer passed to on_packet/on_flow_close,
       or NULL. Optional. */
    void *(*on_flow_open)(struct gaf_plugin *self);
    /* Called when a flow ends. Optional. */
    void (*on_flow_close)(struct gaf_plugin *self, void *flow_ctx);
    /* state: protocol state code, packet_id: packet id within the frame,
       direction: GAF_DIR_*, data/len: full raw frame (incl. length prefix),
       flow_ctx: value returned by on_flow_open.
       returns: GAF_PASS / GAF_DROP / GAF_LOG */
    uint32_t (*on_packet)(struct gaf_plugin *self, void *flow_ctx, uint32_t state, uint32_t packet_id,
                          uint8_t direction, const uint8_t *data, size_t len);
} gaf_plugin;

GAF_EXPORT gaf_plugin *gaf_plugin_init(void);

#endif /* GAF_PLUGIN_H */
