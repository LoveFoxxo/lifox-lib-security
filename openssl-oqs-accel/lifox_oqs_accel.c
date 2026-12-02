/* SPDX-License-Identifier: Apache-2.0 */
/* OpenSSL 3.x/4.x provider: kernel AF_ALG SHA-2 for OQS-adjacent workloads. */
#define _GNU_SOURCE
#include <openssl/core.h>
#include <openssl/core_dispatch.h>
#include <openssl/core_names.h>
#include <openssl/params.h>
#include <linux/if_alg.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

#define LIFOX_PROVIDER_NAME "Lifox OpenSSL OQS AF_ALG Accelerator"
#define LIFOX_PROVIDER_VERSION "1.0.0"

struct lifox_digest {
	int tfm;
	int operation;
	size_t digest_size;
	size_t block_size;
	int streaming;
};

static int lifox_close_fd(int *fd)
{
	int ret = 0;
	if (*fd >= 0) {
		ret = close(*fd);
		*fd = -1;
	}
	return ret;
}

static int lifox_digest_reset(struct lifox_digest *ctx)
{
	lifox_close_fd(&ctx->operation);
	ctx->operation = accept4(ctx->tfm, NULL, NULL, SOCK_CLOEXEC);
	ctx->streaming = 0;
	return ctx->operation >= 0;
}

static void *lifox_digest_newctx(void *provctx, const char *algorithm,
				 size_t digest_size, size_t block_size)
{
	struct sockaddr_alg address;
	struct lifox_digest *ctx;
	(void)provctx;

	ctx = calloc(1, sizeof(*ctx));
	if (ctx == NULL)
		return NULL;
	ctx->tfm = -1;
	ctx->operation = -1;
	ctx->digest_size = digest_size;
	ctx->block_size = block_size;
	ctx->tfm = socket(AF_ALG, SOCK_SEQPACKET | SOCK_CLOEXEC, 0);
	if (ctx->tfm < 0)
		goto error;
	memset(&address, 0, sizeof(address));
	address.salg_family = AF_ALG;
	if (snprintf((char *)address.salg_type, sizeof(address.salg_type),
		     "hash") >= (int)sizeof(address.salg_type) ||
	    snprintf((char *)address.salg_name, sizeof(address.salg_name), "%s",
		     algorithm) >= (int)sizeof(address.salg_name))
		goto error;
	if (bind(ctx->tfm, (struct sockaddr *)&address, sizeof(address)) < 0 ||
	    !lifox_digest_reset(ctx))
		goto error;
	return ctx;
error:
	lifox_close_fd(&ctx->operation);
	lifox_close_fd(&ctx->tfm);
	free(ctx);
	return NULL;
}

static void *lifox_sha256_newctx(void *provctx)
{
	return lifox_digest_newctx(provctx, "sha256", 32, 64);
}

static void *lifox_sha512_newctx(void *provctx)
{
	return lifox_digest_newctx(provctx, "sha512", 64, 128);
}

static int lifox_digest_init(void *vctx, const OSSL_PARAM params[])
{
	struct lifox_digest *ctx = vctx;
	(void)params;
	return ctx != NULL && lifox_digest_reset(ctx);
}

static int lifox_digest_update(void *vctx, const unsigned char *in, size_t inl)
{
	struct lifox_digest *ctx = vctx;
	if (ctx == NULL || ctx->operation < 0 || (in == NULL && inl != 0))
		return 0;
	while (inl > 0) {
		ssize_t written = send(ctx->operation, in, inl, MSG_MORE | MSG_NOSIGNAL);
		if (written < 0) {
			if (errno == EINTR)
				continue;
			return 0;
		}
		if (written == 0)
			return 0;
		in += written;
		inl -= (size_t)written;
		ctx->streaming = 1;
	}
	return 1;
}

static int lifox_digest_final(void *vctx, unsigned char *out, size_t *outl,
			      size_t outsize)
{
	struct lifox_digest *ctx = vctx;
	size_t done = 0;
	if (ctx == NULL || out == NULL || outl == NULL || outsize < ctx->digest_size)
		return 0;
	while (done < ctx->digest_size) {
		ssize_t received = read(ctx->operation, out + done, ctx->digest_size - done);
		if (received < 0) {
			if (errno == EINTR)
				continue;
			return 0;
		}
		if (received == 0)
			return 0;
		done += (size_t)received;
	}
	*outl = done;
	lifox_close_fd(&ctx->operation);
	ctx->streaming = 0;
	return 1;
}

static void lifox_digest_freectx(void *vctx)
{
	struct lifox_digest *ctx = vctx;
	if (ctx == NULL)
		return;
	lifox_close_fd(&ctx->operation);
	lifox_close_fd(&ctx->tfm);
	free(ctx);
}

static void *lifox_digest_dupctx(void *vctx)
{
	struct lifox_digest *ctx = vctx;
	/* AF_ALG cannot fork an in-flight hash state; fail explicitly. */
	if (ctx == NULL || ctx->streaming)
		return NULL;
	return ctx->digest_size == 32 ? lifox_sha256_newctx(NULL) :
	       lifox_sha512_newctx(NULL);
}

static int lifox_digest_get_params(OSSL_PARAM params[], size_t digest_size,
				   size_t block_size)
{
	OSSL_PARAM *p;
	p = OSSL_PARAM_locate(params, OSSL_DIGEST_PARAM_SIZE);
	if (p != NULL && !OSSL_PARAM_set_size_t(p, digest_size))
		return 0;
	p = OSSL_PARAM_locate(params, OSSL_DIGEST_PARAM_BLOCK_SIZE);
	if (p != NULL && !OSSL_PARAM_set_size_t(p, block_size))
		return 0;
	p = OSSL_PARAM_locate(params, OSSL_DIGEST_PARAM_XOF);
	if (p != NULL && !OSSL_PARAM_set_int(p, 0))
		return 0;
	p = OSSL_PARAM_locate(params, OSSL_DIGEST_PARAM_ALGID_ABSENT);
	if (p != NULL && !OSSL_PARAM_set_int(p, 1))
		return 0;
	return 1;
}

static const OSSL_PARAM *lifox_digest_gettable_params(void *provctx)
{
	static const OSSL_PARAM table[] = {
		OSSL_PARAM_size_t(OSSL_DIGEST_PARAM_SIZE, NULL),
		OSSL_PARAM_size_t(OSSL_DIGEST_PARAM_BLOCK_SIZE, NULL),
		OSSL_PARAM_int(OSSL_DIGEST_PARAM_XOF, NULL),
		OSSL_PARAM_int(OSSL_DIGEST_PARAM_ALGID_ABSENT, NULL),
		OSSL_PARAM_END
	};
	(void)provctx;
	return table;
}

static int lifox_sha256_get_params(OSSL_PARAM params[])
{
	return lifox_digest_get_params(params, 32, 64);
}

static int lifox_sha512_get_params(OSSL_PARAM params[])
{
	return lifox_digest_get_params(params, 64, 128);
}

static const OSSL_PARAM *lifox_gettable_params(void *provctx)
{
	static const OSSL_PARAM table[] = {
		OSSL_PARAM_utf8_ptr(OSSL_PROV_PARAM_NAME, NULL, 0),
		OSSL_PARAM_utf8_ptr(OSSL_PROV_PARAM_VERSION, NULL, 0),
		OSSL_PARAM_utf8_ptr(OSSL_PROV_PARAM_BUILDINFO, NULL, 0),
		OSSL_PARAM_END
	};
	(void)provctx;
	return table;
}

static int lifox_get_params(void *provctx, OSSL_PARAM params[])
{
	OSSL_PARAM *p;
	(void)provctx;
	p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_NAME);
	if (p != NULL && !OSSL_PARAM_set_utf8_ptr(p, LIFOX_PROVIDER_NAME))
		return 0;
	p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_VERSION);
	if (p != NULL && !OSSL_PARAM_set_utf8_ptr(p, LIFOX_PROVIDER_VERSION))
		return 0;
	p = OSSL_PARAM_locate(params, OSSL_PROV_PARAM_BUILDINFO);
	if (p != NULL && !OSSL_PARAM_set_utf8_ptr(p, "AF_ALG; SHA-256/SHA-512; no weak algorithms"))
		return 0;
	return 1;
}

static const OSSL_DISPATCH lifox_sha256_functions[] = {
	{ OSSL_FUNC_DIGEST_NEWCTX, (void (*)(void))lifox_sha256_newctx },
	{ OSSL_FUNC_DIGEST_INIT, (void (*)(void))lifox_digest_init },
	{ OSSL_FUNC_DIGEST_UPDATE, (void (*)(void))lifox_digest_update },
	{ OSSL_FUNC_DIGEST_FINAL, (void (*)(void))lifox_digest_final },
	{ OSSL_FUNC_DIGEST_FREECTX, (void (*)(void))lifox_digest_freectx },
	{ OSSL_FUNC_DIGEST_DUPCTX, (void (*)(void))lifox_digest_dupctx },
	{ OSSL_FUNC_DIGEST_GET_PARAMS, (void (*)(void))lifox_sha256_get_params },
	{ OSSL_FUNC_DIGEST_GETTABLE_PARAMS, (void (*)(void))lifox_digest_gettable_params },
	{ 0, NULL }
};

static const OSSL_DISPATCH lifox_sha512_functions[] = {
	{ OSSL_FUNC_DIGEST_NEWCTX, (void (*)(void))lifox_sha512_newctx },
	{ OSSL_FUNC_DIGEST_INIT, (void (*)(void))lifox_digest_init },
	{ OSSL_FUNC_DIGEST_UPDATE, (void (*)(void))lifox_digest_update },
	{ OSSL_FUNC_DIGEST_FINAL, (void (*)(void))lifox_digest_final },
	{ OSSL_FUNC_DIGEST_FREECTX, (void (*)(void))lifox_digest_freectx },
	{ OSSL_FUNC_DIGEST_DUPCTX, (void (*)(void))lifox_digest_dupctx },
	{ OSSL_FUNC_DIGEST_GET_PARAMS, (void (*)(void))lifox_sha512_get_params },
	{ OSSL_FUNC_DIGEST_GETTABLE_PARAMS, (void (*)(void))lifox_digest_gettable_params },
	{ 0, NULL }
};

static const OSSL_ALGORITHM lifox_digests[] = {
	{ "SHA2-256:SHA256", "provider=lifox-oqs-accel", lifox_sha256_functions,
	  "Linux AF_ALG SHA-256" },
	{ "SHA2-512:SHA512", "provider=lifox-oqs-accel", lifox_sha512_functions,
	  "Linux AF_ALG SHA-512" },
	{ NULL, NULL, NULL, NULL }
};

static const OSSL_ALGORITHM *lifox_query(void *provctx, int operation_id,
					 int *no_cache)
{
	(void)provctx;
	*no_cache = 0;
	return operation_id == OSSL_OP_DIGEST ? lifox_digests : NULL;
}

static void lifox_teardown(void *provctx)
{
	(void)provctx;
}

static const OSSL_DISPATCH lifox_provider_functions[] = {
	{ OSSL_FUNC_PROVIDER_GET_PARAMS, (void (*)(void))lifox_get_params },
	{ OSSL_FUNC_PROVIDER_GETTABLE_PARAMS, (void (*)(void))lifox_gettable_params },
	{ OSSL_FUNC_PROVIDER_QUERY_OPERATION, (void (*)(void))lifox_query },
	{ OSSL_FUNC_PROVIDER_TEARDOWN, (void (*)(void))lifox_teardown },
	{ 0, NULL }
};

OSSL_provider_init_fn OSSL_provider_init;
int OSSL_provider_init(const OSSL_CORE_HANDLE *handle, const OSSL_DISPATCH *in,
		       const OSSL_DISPATCH **out, void **provctx)
{
	(void)handle;
	(void)in;
	*provctx = NULL;
	*out = lifox_provider_functions;
	return 1;
}
