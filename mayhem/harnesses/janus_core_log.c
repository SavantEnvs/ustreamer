// The Janus plugin is a shared object loaded into the Janus core, which provides its logging
// globals and janus_vprintf() (janus/src/uslibs/logging_base.h logs through them). These are the
// host-process symbols the plugin code links against; logging is a no-op here.
int janus_log_level = 0;
int janus_log_timestamps = 0;
int janus_log_colors = 0;
char *janus_log_global_prefix = 0;
void janus_vprintf(const char *format, ...) { (void)format; }
