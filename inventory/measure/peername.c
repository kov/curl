/* The probe peername.py runs: one easy handle, one transfer or more
   ("--next"), each option given as key=value. It prints the path of the
   libcurl it loaded, any option refused, and each transfer's result. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <locale.h>
#include <curl/curl.h>

static size_t sink(char *p, size_t s, size_t n, void *u)
{
  (void)p;
  (void)u;
  return s * n;
}

/* The libcurl this process mapped, as the kernel names the file. */
static void which(void)
{
  FILE *f = fopen("/proc/self/maps", "r");
  char line[1024];
  while(f && fgets(line, sizeof(line), f)) {
    char *p = strstr(line, "/");
    if(p && strstr(p, "libcurl")) {
      p[strcspn(p, "\n")] = 0;
      printf("MAP %s\n", p);
      break;
    }
  }
  if(f)
    fclose(f);
}

static char *slurp(const char *path, size_t *len)
{
  FILE *f = fopen(path, "rb");
  char *b = malloc(1 << 20);
  if(!f || !b) {
    perror(path);
    exit(99);
  }
  *len = fread(b, 1, 1 << 20, f);
  fclose(f);
  return b;
}

int main(int argc, char **argv)
{
  CURL *h;
  char err[CURL_ERROR_SIZE];
  struct curl_slist *res = NULL;
  int i, n = 0;
  long sslopts = 0;
  setlocale(LC_ALL, "");
  curl_global_init(CURL_GLOBAL_ALL);
  which();
  h = curl_easy_init();
  curl_easy_setopt(h, CURLOPT_WRITEFUNCTION, sink);
  curl_easy_setopt(h, CURLOPT_ERRORBUFFER, err);
  curl_easy_setopt(h, CURLOPT_TIMEOUT, 15L);
  curl_easy_setopt(h, CURLOPT_CAPATH, NULL);
  curl_easy_setopt(h, CURLOPT_PROXY_CAPATH, NULL);
  curl_easy_setopt(h, CURLOPT_NOPROXY, "");
  for(i = 1; i <= argc; i++) {
    const char *a = i < argc ? argv[i] : "--next";
    const char *v = strchr(a, '=');
    CURLcode rc = CURLE_OK;
    if(!strcmp(a, "--next")) {
      long vr = -1, pvr = -1, code = 0, conns = -1;
      CURLcode r;
      curl_easy_setopt(h, CURLOPT_RESOLVE, res);
      err[0] = 0;
      r = curl_easy_perform(h);
      curl_easy_getinfo(h, CURLINFO_SSL_VERIFYRESULT, &vr);
      curl_easy_getinfo(h, CURLINFO_PROXY_SSL_VERIFYRESULT, &pvr);
      curl_easy_getinfo(h, CURLINFO_RESPONSE_CODE, &code);
      curl_easy_getinfo(h, CURLINFO_NUM_CONNECTS, &conns);
      printf("T%d rc=%d http=%ld verify=%ld pverify=%ld conns=%ld msg=%s\n",
             ++n, (int)r, code, vr, pvr, conns, err);
      fflush(stdout);
      continue;
    }
    if(!v) {
      fprintf(stderr, "bad arg %s\n", a);
      return 98;
    }
    v++;
#define IS(k) (!strncmp(a, k "=", sizeof(k)))
    if(IS("url"))
      rc = curl_easy_setopt(h, CURLOPT_URL, v);
    else if(IS("ca"))
      rc = curl_easy_setopt(h, CURLOPT_CAINFO, *v ? v : NULL);
    else if(IS("cablob") || IS("pcablob")) {
      struct curl_blob b;
      int proxy = a[0] == 'p';
      b.data = slurp(v, &b.len);
      b.flags = CURL_BLOB_COPY;
      curl_easy_setopt(h, proxy ? CURLOPT_PROXY_CAINFO : CURLOPT_CAINFO,
                       NULL);
      rc = curl_easy_setopt(h, proxy ? CURLOPT_PROXY_CAINFO_BLOB :
                            CURLOPT_CAINFO_BLOB, &b);
      free(b.data);
    }
    else if(IS("vp"))
      rc = curl_easy_setopt(h, CURLOPT_SSL_VERIFYPEER, atol(v));
    else if(IS("vh"))
      rc = curl_easy_setopt(h, CURLOPT_SSL_VERIFYHOST, atol(v));
    else if(IS("pin"))
      rc = curl_easy_setopt(h, CURLOPT_PINNEDPUBLICKEY, *v ? v : NULL);
    else if(IS("proxy"))
      rc = curl_easy_setopt(h, CURLOPT_PROXY, v);
    else if(IS("pca"))
      rc = curl_easy_setopt(h, CURLOPT_PROXY_CAINFO, *v ? v : NULL);
    else if(IS("pvp"))
      rc = curl_easy_setopt(h, CURLOPT_PROXY_SSL_VERIFYPEER, atol(v));
    else if(IS("pvh"))
      rc = curl_easy_setopt(h, CURLOPT_PROXY_SSL_VERIFYHOST, atol(v));
    else if(IS("ppin"))
      rc = curl_easy_setopt(h, CURLOPT_PROXY_PINNEDPUBLICKEY, *v ? v : NULL);
    else if(IS("resolve"))
      res = curl_slist_append(res, v);
    else if(IS("h3"))
      rc = curl_easy_setopt(h, CURLOPT_HTTP_VERSION,
                            (long)CURL_HTTP_VERSION_3ONLY);
    else if(IS("fresh"))
      rc = curl_easy_setopt(h, CURLOPT_FRESH_CONNECT, atol(v));
    else if(IS("early")) {
      sslopts = atol(v) ? (sslopts | CURLSSLOPT_EARLYDATA) :
        (sslopts & ~CURLSSLOPT_EARLYDATA);
      rc = curl_easy_setopt(h, CURLOPT_SSL_OPTIONS, sslopts);
    }
    else if(IS("v"))
      rc = curl_easy_setopt(h, CURLOPT_VERBOSE, atol(v));
    else {
      fprintf(stderr, "unknown arg %s\n", a);
      return 98;
    }
    if(rc)
      printf("SETOPT %.*s rc=%d\n", (int)(v - a - 1), a, (int)rc);
  }
  curl_easy_cleanup(h);
  curl_slist_free_all(res);
  curl_global_cleanup();
  return 0;
}
