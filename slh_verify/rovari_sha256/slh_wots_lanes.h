/*
 * slh_wots_lanes.h
 * WOTS+ chains on the CPU, SCE and BIO
 *
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef ROVARI_SLH_WOTS_LANES_H
#define ROVARI_SLH_WOTS_LANES_H

#include "sha256_rv32.h"
#include "sce_sha256.h"

#ifdef ROVARI_SLH_BIO
#include "../rovari_bio/bio_lanes.h"
#endif

typedef struct {
  uint32_t v[24];    // state, then block
  uint32_t w[24];    // working words
  uint32_t k;        // chain number
  uint32_t addr;     // hash address
  uint32_t left;     // steps left
  uint32_t part;     // next CPU part
  uint32_t slot;     // SCE message slot
  int prf;           // first block of a new key
  int active;        // has a chain
  int fresh;         // write the whole block
  int ready;         // block is ready
} rovari_lane_t;

typedef struct {
  slh_var_t      *var;
  uint8_t        *out;
  const uint8_t  *sig;     // chain starts, NULL when making keys
  const uint32_t *msg;     // start addresses
  uint32_t        w1;
  uint32_t        words;
  uint32_t        next;
  uint32_t        last;    // end of the free chains
  uint32_t        len;
  uint32_t        rem;     // work left
  uint32_t        prf[16];
  uint32_t        f0[16];
  uint32_t        ivn[8];  // start state for BIO
} rovari_wots_job_t;

// Build a block with the library
static void rovari_lane_block(slh_var_t *var, uint32_t *v, const uint8_t *x)
{
  sha2_256_t sha2;

  sha2_256_copy(&sha2, &var->sha2_256_pk_seed);
  sha2_256_adrsc(&sha2, var);
  sha2_256_update(&sha2, x, var->prm->n);
  sha2_256_final_pad(&sha2);
  memcpy(v, sha2.s, 24 * sizeof(uint32_t));
  slh_zeroize(&sha2, sizeof(sha2));
}

// Put a chain value and hash address in a block
// The value starts halfway into word 5
static void rovari_lane_patch(uint32_t *m, const uint32_t *o, uint32_t words,
                              uint32_t addr)
{
  uint32_t i;

  m[5] = ((addr & 0xFFu) << 8) | ((addr >> 8) & 0xFFu) | (o[0] << 16);
  for (i = 1; i < words; i++)
  {
    m[5 + i] = (o[i - 1] >> 16) | (o[i] << 16);
  }
  m[5 + words] = (o[words - 1] >> 16) | (m[5 + words] & 0xFFFF0000u);
}

// Copy a block and set the chain number
static void rovari_lane_template(uint32_t *m, const uint32_t *t, uint32_t k)
{
  uint8_t *mp = (uint8_t *)m;

  for (uint32_t i = 0; i < 16; i++)
  {
    m[i] = t[i];
  }
  mp[14] = (uint8_t)(k >> 24);
  mp[15] = (uint8_t)(k >> 16);
  mp[16] = (uint8_t)(k >> 8);
  mp[17] = (uint8_t)k;
}

static void rovari_lane_state(const rovari_wots_job_t *j, rovari_lane_t *l)
{
  for (uint32_t i = 0; i < 8; i++)
  {
    l->v[i] = j->var->sha2_256_pk_seed.s[i];
  }
}

// Give a lane its next chain
static void rovari_lane_begin(rovari_wots_job_t *j, rovari_lane_t *l)
{
  size_t n = j->var->prm->n;

  l->active = 0;

  while (j->next < j->last)
  {
    uint32_t k = j->next++;

    if (j->sig == NULL)
    {
      rovari_lane_state(j, l);
      rovari_lane_template(&l->v[8], j->prf, k);
      l->prf = 1;
      l->addr = 0;
      l->left = j->w1;
    }
    else
    {
      uint32_t o[SLH_MAX_N / 4];
      uint32_t steps = j->w1 - j->msg[k];

      if (steps == 0)
      {
        memcpy(j->out + k * n, j->sig + k * n, n);
        continue;
      }

      memcpy(o, j->sig + k * n, n);
      rovari_lane_state(j, l);
      rovari_lane_template(&l->v[8], j->f0, k);
      rovari_lane_patch(&l->v[8], o, j->words, j->msg[k]);
      l->prf = 0;
      l->addr = j->msg[k];
      l->left = steps - 1;
      j->rem -= steps;
    }

    l->k = k;
    l->part = 0;
    l->active = 1;
    l->fresh = 1;
    l->ready = 1;
    return;
  }
}

// Store a finished chain or set up the next step
static void rovari_lane_next(rovari_wots_job_t *j, rovari_lane_t *l, int cpu)
{
  if (l->left == 0)
  {
    memcpy(j->out + l->k * j->var->prm->n, l->v, j->var->prm->n);
    rovari_lane_begin(j, l);
    return;
  }

  if (l->prf)
  {
    rovari_lane_template(&l->v[8], j->f0, l->k);
    l->prf = 0;
    l->addr = 0;
    l->fresh = 1;
  }
  else
  {
    l->addr++;
  }
  rovari_lane_patch(&l->v[8], l->v, j->words, l->addr);
  if (cpu)
  {
    rovari_lane_state(j, l);
  }

  l->left--;
  l->ready = 1;
}

static void rovari_lane_cpu_part(rovari_lane_t *l)
{
  switch (l->part)
  {
    case 0:
      rovari_sha256_rv32_part0(l->v, l->w);
      break;
    case 1:
      rovari_sha256_rv32_part1(l->w);
      break;
    case 2:
      rovari_sha256_rv32_part2(l->w);
      break;
    default:
      rovari_sha256_rv32_part3(l->v, l->w);
      break;
  }
  l->part = (l->part + 1) & 3;
}

// Start a block on the SCE
static void rovari_lane_start(rovari_lane_t *l, uint32_t words)
{
  HASH_SEGPTR(4) = l->slot;
  if (l->fresh)
  {
    rovari_sce_sha256_start_iv(&l->v[8], l->slot, 0, 16);
    l->fresh = 0;
  }
  else
  {
    rovari_sce_sha256_start_iv(&l->v[8], l->slot, 5, words + 1);
  }
  l->ready = 0;
}

#ifdef ROVARI_SLH_BIO
typedef struct {
  int      active;
  uint32_t k;
} rovari_bio_lane_t;

// Give a core a chain if it is worth it
static void rovari_bio_begin(rovari_wots_job_t *j, uint32_t c,
                             rovari_bio_lane_t *bl)
{
  size_t n = j->var->prm->n;

  while (j->last > j->next)
  {
    uint32_t k = j->last - 1;
    uint32_t steps = j->w1 - j->msg[k];
    uint32_t m[16];
    uint32_t o[SLH_MAX_N / 4];
    uint32_t *job = rovari_bio_jobs[c];

    if (steps == 0)
    {
      memcpy(j->out + k * n, j->sig + k * n, n);
      j->last--;
      continue;
    }

    if (steps * ROVARI_BIO_RATIO > j->rem - steps)
    {
      return;
    }

    j->last--;
    j->rem -= steps;

    memcpy(o, j->sig + k * n, n);
    rovari_lane_template(m, j->f0, k);
    rovari_lane_patch(m, o, j->words, j->msg[k]);

    for (uint32_t i = 0; i < 8; i++)
    {
      job[i] = j->ivn[i];
    }
    for (uint32_t i = 0; i < 16; i++)
    {
      job[8 + i] = rovari_bswap(m[i]);
    }
    job[24] = steps;
    job[25] = j->msg[k];

    rovari_bio_flush();
    bio_fifo_push(c, (uint32_t)(uintptr_t)job);
    bl->active = 1;
    bl->k = k;
    return;
  }
}

// Take finished chains from the cores
static void rovari_bio_collect(rovari_wots_job_t *j, rovari_bio_lane_t *bl)
{
  uint32_t busy = 0;
  uint32_t done;

  for (uint32_t c = 0; c < ROVARI_BIO_CORES; c++)
  {
    if (bl[c].active)
    {
      busy |= 1u << c;
    }
  }

  done = BIO_SFR_EVENT_STATUS & busy;
  if (done == 0)
  {
    return;
  }

  BIO_SFR_EVENT_CLR = done;
  rovari_bio_flush();

  for (uint32_t c = 0; c < ROVARI_BIO_CORES; c++)
  {
    if (done & (1u << c))
    {
      uint8_t *dst = j->out + bl[c].k * j->var->prm->n;

      for (uint32_t i = 0; i < j->words; i++)
      {
        uint32_t w = rovari_bio_jobs[c][26 + i];

        dst[4 * i] = (uint8_t)(w >> 24);
        dst[4 * i + 1] = (uint8_t)(w >> 16);
        dst[4 * i + 2] = (uint8_t)(w >> 8);
        dst[4 * i + 3] = (uint8_t)w;
      }
      bl[c].active = 0;
    }
  }
}
#endif

// Run all the chains
static void rovari_lanes_run(rovari_wots_job_t *j)
{
  rovari_lane_t s[2];
  rovari_lane_t cl;
  uint32_t cur = 0;
  int bio_busy = 0;
#ifdef ROVARI_SLH_BIO
  rovari_bio_lane_t bl[ROVARI_BIO_CORES];
  int use_bio = rovari_bio_ready && j->sig != NULL && j->words == 4;

  for (uint32_t c = 0; c < ROVARI_BIO_CORES; c++)
  {
    bl[c].active = 0;
  }
#endif

  s[0].slot = 0;
  s[1].slot = 16;
  rovari_lane_begin(j, &s[0]);
  rovari_lane_begin(j, &s[1]);
  rovari_lane_begin(j, &cl);

  while (s[0].active || s[1].active || cl.active || bio_busy)
  {
    rovari_lane_t *a = &s[cur];
    rovari_lane_t *b = &s[cur ^ 1];
    int started = 0;

#ifdef ROVARI_SLH_BIO
    if (use_bio)
    {
      rovari_bio_collect(j, bl);
      bio_busy = 0;
      for (uint32_t c = 0; c < ROVARI_BIO_CORES; c++)
      {
        if (!bl[c].active)
        {
          rovari_bio_begin(j, c, &bl[c]);
        }
        bio_busy |= bl[c].active;
      }
    }
#endif

    // Move the last CPU chain to the SCE
    if (j->next >= j->last && cl.active && cl.part == 0)
    {
      rovari_lane_t *f = !a->active ? a : !b->active ? b : NULL;

      if (f != NULL)
      {
        uint32_t slot = f->slot;

        *f = cl;
        f->slot = slot;
        f->fresh = 1;
        f->ready = 1;
        cl.active = 0;
      }
    }

    if (a->active && a->ready)
    {
      rovari_lane_start(a, j->words);
      started = 1;
    }

    // Set up the next SCE block while waiting
    if (b->active && !b->ready)
    {
      rovari_lane_next(j, b, 0);
    }

    if (cl.active)
    {
      rovari_lane_cpu_part(&cl);
      if (cl.part == 0)
      {
        rovari_lane_next(j, &cl, 1);
      }
    }

    if (started)
    {
      if (rovari_sce_sha256_finish_iv(a->v, j->words) != 0)
      {
        rovari_lane_state(j, a);
        rovari_sha256_compress_rv32(a->v);
        a->fresh = 1;
      }
    }
    else if (a->active && !a->ready)
    {
      rovari_lane_next(j, a, 0);
    }

    cur ^= 1;
  }

  slh_zeroize(s, sizeof(s));
  slh_zeroize(&cl, sizeof(cl));
}

// Make the first F block
static void rovari_lanes_f0(rovari_wots_job_t *j)
{
  uint32_t v[24];
  uint8_t zero[SLH_MAX_N];

  memset(zero, 0, sizeof(zero));
  adrs_set_chain_address(j->var, 0);
  adrs_set_hash_address(j->var, 0);
  rovari_lane_block(j->var, v, zero);
  memcpy(j->f0, &v[8], sizeof(j->f0));
}

// Make a WOTS+ public key
static void rovari_wots_pkgen(slh_var_t *var, uint8_t *out, uint32_t len,
                              uint32_t w1)
{
  rovari_wots_job_t j;
  uint32_t v[24];

  if (rovari_sce_sha256_set_iv(var->sha2_256_pk_seed.s) != 0)
  {
    uint8_t *sk = out;

    for (uint32_t k = 0; k < len; k++)
    {
      adrs_set_chain_address(var, k);
      var->prm->wots_chain(var, sk, w1);
      sk += var->prm->n;
    }
    return;
  }

  j.var = var;
  j.out = out;
  j.sig = NULL;
  j.msg = NULL;
  j.w1 = w1;
  j.words = var->prm->n / 4;
  j.next = 0;
  j.last = len;
  j.len = len;
  j.rem = 0;

  adrs_set_chain_address(var, 0);
  adrs_set_type(var, ADRS_WOTS_PRF);
  adrs_set_tree_index(var, 0);
  rovari_lane_block(var, v, var->sk_seed);
  memcpy(j.prf, &v[8], sizeof(j.prf));
  slh_zeroize(v, sizeof(v));

  adrs_set_type(var, ADRS_WOTS_HASH);
  adrs_set_tree_index(var, 0);
  rovari_lanes_f0(&j);

  rovari_lanes_run(&j);
  slh_zeroize(&j, sizeof(j));
}

// Make a WOTS+ public key from a signature
static void rovari_wots_pk_from_sig(slh_var_t *var, uint8_t *out,
                                    const uint8_t *sig, const uint32_t *msg,
                                    uint32_t len, uint32_t w1)
{
  rovari_wots_job_t j;

  if (rovari_sce_sha256_set_iv(var->sha2_256_pk_seed.s) != 0)
  {
    size_t n = var->prm->n;

    for (uint32_t k = 0; k < len; k++)
    {
      adrs_set_chain_address(var, k);
      var->prm->chain(var, out + k * n, sig + k * n, msg[k], w1 - msg[k]);
    }
    return;
  }

  j.var = var;
  j.out = out;
  j.sig = sig;
  j.msg = msg;
  j.w1 = w1;
  j.words = var->prm->n / 4;
  j.next = 0;
  j.last = len;
  j.len = len;
  j.rem = 0;
  for (uint32_t k = 0; k < len; k++)
  {
    j.rem += w1 - msg[k];
  }
#ifdef ROVARI_SLH_BIO
  for (uint32_t i = 0; i < 8; i++)
  {
    j.ivn[i] = rovari_bswap(var->sha2_256_pk_seed.s[i]);
  }
#endif

  rovari_lanes_f0(&j);
  rovari_lanes_run(&j);
  slh_zeroize(&j, sizeof(j));
}

#endif
