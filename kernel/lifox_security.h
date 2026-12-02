/* SPDX-License-Identifier: GPL-2.0-only */
#ifndef LIFOX_LIB_SECURITY_H
#define LIFOX_LIB_SECURITY_H

#include <linux/gfp.h>
#include <linux/mm.h>
#include <linux/mm_types.h>
#include <linux/types.h>

struct folio;
struct lifox_swap_cipher;

/* Encrypted-swap lifecycle.  A NULL context must never mean plaintext. */
int lifox_swap_cipher_init(struct lifox_swap_cipher **ctx);
void lifox_swap_cipher_exit(struct lifox_swap_cipher *ctx);
int lifox_swap_cipher_folio(struct lifox_swap_cipher *ctx,
			    struct folio *source, struct folio *destination,
			    unsigned long entry_val, bool decrypt);

/* Hierarchical ring-0/ring-3 memory policy. */
int lifox_mm_init(struct mm_struct *mm, struct task_struct *owner);
void lifox_mm_exit(struct mm_struct *mm);
int lifox_mmap_admit(struct mm_struct *mm, struct file *file,
		     unsigned long len, unsigned long flags);
unsigned long lifox_brk_admit(struct mm_struct *mm, unsigned long oldbrk,
			      unsigned long newbrk);
bool lifox_ring0_admit(gfp_t gfp, unsigned int order);
long lifox_mem_set_weight(struct mm_struct *mm, unsigned long weight);
long lifox_mem_get_status(struct mm_struct *mm, unsigned long user_status);

#endif /* LIFOX_LIB_SECURITY_H */
