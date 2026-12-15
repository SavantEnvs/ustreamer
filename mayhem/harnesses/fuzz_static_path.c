// Fuzz the static file lookup of the HTTP server (src/ustreamer/http/server.c _http_callback_static):
// the request URI is parsed and %-decoded by libevent exactly as the server does, then resolved by
// us_find_static_file_path() (http/static.c -> us_simplify_request_path() in http/path.c, the
// lighttpd-derived path normalizer) against a --static root, and typed by us_guess_mime_type().
//
// The static root is a scratch directory made once under $TMPDIR and never written afterwards. A
// path that resolves outside the root is a directory-traversal bug: the harness aborts on it.
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>

#include <event2/http.h>
#include <event2/keyvalq_struct.h>

#include "libs/logging.h"
#include "ustreamer/http/static.h"
#include "ustreamer/http/mime.h"

static char g_root[4096];

static void _write_file(const char *rel, const char *text) {
	char path[4200];
	snprintf(path, sizeof(path), "%s/%s", g_root, rel);
	FILE *f = fopen(path, "w");
	if (f == NULL) {
		abort();
	}
	fputs(text, f);
	fclose(f);
}

int LLVMFuzzerInitialize(int *argc, char ***argv) {
	(void)argc; (void)argv;
	US_LOGGING_INIT;
	const char *tmp = getenv("TMPDIR");
	char base[4096];
	snprintf(base, sizeof(base), "%s/ustreamer-static-XXXXXX", (tmp && tmp[0]) ? tmp : "/tmp");
	if (mkdtemp(base) == NULL) {
		abort();
	}
	snprintf(g_root, sizeof(g_root), "%s/www", base);
	char p[4200];
	mkdir(g_root, 0755);
	snprintf(p, sizeof(p), "%s/sub", g_root); mkdir(p, 0755);
	snprintf(p, sizeof(p), "%s/empty", g_root); mkdir(p, 0755);
	_write_file("index.html", "<html></html>");
	_write_file("sub/index.html", "<html></html>");
	_write_file("sub/app.js", "1;");
	_write_file("style.css", "a{}");
	_write_file("a b.txt", "x");
	snprintf(p, sizeof(p), "%s/secret", base);
	FILE *f = fopen(p, "w");
	if (f) { fputs("secret", f); fclose(f); }
	return 0;
}

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size) {
	char *uri_str = malloc(size + 1);
	memcpy(uri_str, data, size);
	uri_str[size] = '\0';

	struct evhttp_uri *uri = evhttp_uri_parse(uri_str);
	if (uri != NULL) {
		const char *uri_path = evhttp_uri_get_path(uri);
		if (uri_path == NULL) {
			uri_path = "/";
		}
		char *decoded = evhttp_uridecode(uri_path, 0, NULL);
		if (decoded != NULL) {
			char *found = us_find_static_file_path(g_root, decoded);
			if (found != NULL) {
				const size_t rl = strlen(g_root);
				if (strncmp(found, g_root, rl) != 0 || found[rl] != '/' || strstr(found, "/../") != NULL
					|| strstr(found, "secret") != NULL) {
					fprintf(stderr, "static path escaped the root: %s -> %s\n", decoded, found);
					abort();
				}
				(void)us_guess_mime_type(found);
				free(found);
			}
			free(decoded);
		}
		evhttp_uri_free(uri);
	}
	free(uri_str);
	return 0;
}
