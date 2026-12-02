// SPDX-License-Identifier: GPL-2.0-only
/* Lifox encrypted swap: per-area AES-256-XTS, no plaintext fallback. */
#include <crypto/skcipher.h>
#include <linux/completion.h>
#include <linux/crypto.h>
#include <linux/err.h>
#include <linux/highmem.h>
#include <linux/kernel.h>
#include <linux/mm.h>
#include <linux/scatterlist.h>
#include <linux/slab.h>
#include <linux/swapops.h>

#include "../../lifox-lib-math/kernel/lifox_math.h"
#include "lifox_security.h"

struct lifox_swap_cipher {
	struct crypto_skcipher *tfm;
	u8 salt[LIFOX_SWAP_IV_SIZE];
	atomic64_t encrypted_pages;
	atomic64_t failed_pages;
};

int lifox_swap_cipher_init(struct lifox_swap_cipher **out)
{
	struct lifox_boot_key material;
	struct lifox_swap_cipher *ctx;
	int ret;

	if (!out)
		return -EINVAL;
	*out = NULL;

	ctx = kzalloc(sizeof(*ctx), GFP_KERNEL | __GFP_NOWARN);
	if (!ctx)
		return -ENOMEM;

	ctx->tfm = crypto_alloc_skcipher("xts(aes)", 0, 0);
	if (IS_ERR(ctx->tfm)) {
		ret = PTR_ERR(ctx->tfm);
		pr_err("lifox: xts(aes) unavailable; refusing plaintext swap: %d\n",
		       ret);
		goto free_ctx;
	}
	if (crypto_skcipher_ivsize(ctx->tfm) != LIFOX_SWAP_IV_SIZE) {
		ret = -EINVAL;
		goto free_tfm;
	}

	ret = lifox_math_make_boot_key(&material);
	if (ret)
		goto free_tfm;
	ret = crypto_skcipher_setkey(ctx->tfm, material.key,
				     sizeof(material.key));
	memcpy(ctx->salt, material.salt, sizeof(ctx->salt));
	lifox_math_clear_boot_key(&material);
	if (ret)
		goto free_tfm;

	atomic64_set(&ctx->encrypted_pages, 0);
	atomic64_set(&ctx->failed_pages, 0);
	*out = ctx;
	pr_info("lifox: encrypted swap area initialized with ephemeral AES-256-XTS key\n");
	return 0;

free_tfm:
	crypto_free_skcipher(ctx->tfm);
free_ctx:
	memzero_explicit(ctx, sizeof(*ctx));
	kfree(ctx);
	return ret;
}

void lifox_swap_cipher_exit(struct lifox_swap_cipher *ctx)
{
	if (!ctx)
		return;
	crypto_free_skcipher(ctx->tfm);
	memzero_explicit(ctx, sizeof(*ctx));
	kfree(ctx);
}

int lifox_swap_cipher_folio(struct lifox_swap_cipher *ctx,
			    struct folio *source, struct folio *destination,
			    unsigned long entry_val, bool decrypt)
{
	struct skcipher_request *request;
	swp_entry_t entry = { .val = entry_val };
	unsigned long page, pages;
	int ret = 0;

	if (!ctx || !source || !destination)
		return -EINVAL;
	pages = folio_nr_pages(source);
	if (pages != folio_nr_pages(destination) || !pages)
		return -EINVAL;

	request = skcipher_request_alloc(ctx->tfm, GFP_NOIO | __GFP_NOWARN);
	if (!request)
		return -ENOMEM;

	for (page = 0; page < pages; page++, entry.val++) {
		struct scatterlist source_sg, destination_sg;
		u8 iv[LIFOX_SWAP_IV_SIZE];
		void *source_address, *destination_address;
		DECLARE_CRYPTO_WAIT(wait);

		lifox_math_swap_iv(iv, ctx->salt, swp_offset(entry), swp_type(entry));
		source_address = kmap_local_folio(source, page * PAGE_SIZE);
		destination_address = kmap_local_folio(destination, page * PAGE_SIZE);
		sg_init_one(&source_sg, source_address, PAGE_SIZE);
		sg_init_one(&destination_sg, destination_address, PAGE_SIZE);
		skcipher_request_set_callback(request, CRYPTO_TFM_REQ_MAY_SLEEP,
					      crypto_req_done, &wait);
		skcipher_request_set_crypt(request, &source_sg, &destination_sg,
					   PAGE_SIZE, iv);
		ret = decrypt ? crypto_skcipher_decrypt(request) :
				crypto_skcipher_encrypt(request);
		ret = crypto_wait_req(ret, &wait);
		kunmap_local(destination_address);
		kunmap_local(source_address);
		memzero_explicit(iv, sizeof(iv));
		if (ret) {
			atomic64_inc(&ctx->failed_pages);
			break;
		}
		atomic64_inc(&ctx->encrypted_pages);
	}

	skcipher_request_free(request);
	return ret;
}
