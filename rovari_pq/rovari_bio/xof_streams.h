/*
 * xof_streams.h
 * Runs many SHAKE128 streams on the CPU, SCE and BIO
 * For public data only
 *
 * Copyright (c) 2026 Armstrong Subero
 * SPDX-License-Identifier: Apache-2.0
 */

#ifndef ROVARI_XOF_STREAMS_H
#define ROVARI_XOF_STREAMS_H

#include <stdint.h>
#include <string.h>
#include "bio_xof_lanes.h"

#if defined(ROVARI_PQ_SCE_KECCAK)
#include "../rovari_keccak/sce_keccak.h"
#endif

#define ROVARI_XOF_RATE        168u
#define ROVARI_XOF_MAX_BLOCKS  5u
#define ROVARI_XOF_SEED        32u
#define ROVARI_XOF_MAX_STREAMS 56u

typedef void (*rovari_xof_permute_fn)(uint64_t *state);
typedef void (*rovari_xof_sink_fn)(void *arg, unsigned idx, const uint8_t *bytes,
                                   const void *state);

// Matrix queued ahead of time
static struct
{
  int active;
  unsigned n;
  unsigned blocks;
  unsigned back;
  uint8_t seed[ROVARI_XOF_SEED];
  uint8_t tails[ROVARI_XOF_MAX_STREAMS][2];
} rovari_xof_pre;

// Absorb the seed and the two index bytes
static void rovari_xof_absorb(uint64_t *s, const uint8_t *seed, const uint8_t *tail)
{
  uint8_t block[40];

  memset(s, 0, 25 * sizeof(uint64_t));
  memset(block, 0, sizeof(block));
  memcpy(block, seed, ROVARI_XOF_SEED);
  block[ROVARI_XOF_SEED] = tail[0];
  block[ROVARI_XOF_SEED + 1] = tail[1];
  block[ROVARI_XOF_SEED + 2] = 0x1F;
  memcpy(s, block, sizeof(block));
  s[20] ^= (uint64_t)0x80 << 56;
}

// Run one stream on the CPU
static void rovari_xof_on_cpu(unsigned idx, const uint8_t *seed, const uint8_t *tail,
                              unsigned blocks, rovari_xof_permute_fn permute,
                              rovari_xof_sink_fn sink, void *arg)
{
  uint64_t s[25];
  uint8_t buf[ROVARI_XOF_MAX_BLOCKS * ROVARI_XOF_RATE];

  rovari_xof_absorb(s, seed, tail);

  for (unsigned b = 0; b < blocks; b++)
  {
    permute(s);
    memcpy(buf + b * ROVARI_XOF_RATE, s, ROVARI_XOF_RATE);
  }

  sink(arg, idx, buf, s);
  rovari_xof_wipe(s, sizeof(s));
  rovari_xof_wipe(buf, sizeof(buf));
}

// Queue one stream on a core, returns 0 if taken
static int rovari_xof_queue(uint32_t c, unsigned idx, const uint8_t *seed,
                            const uint8_t *tail, unsigned blocks)
{
  uint64_t s[25];
  int slot;

  rovari_xof_absorb(s, seed, tail);
  slot = rovari_xof_start(c, s, blocks, ROVARI_XOF_RATE / 4, idx);
  rovari_xof_wipe(s, sizeof(s));

  return slot < 0 ? -1 : 0;
}

// Drop all queued work
__attribute__((unused))
static void rovari_xof_abandon(void)
{
  uint32_t idle = 0;
  uint32_t c, s;

  rovari_xof_pre.active = 0;

  while (rovari_bio_ready && rovari_xof_running != 0)
  {
    if (rovari_xof_next_done(&c, &s))
    {
      rovari_xof_release(c, s);
      idle = 0;
    }
    else if (++idle > ROVARI_XOF_PATIENCE)
    {
#if !defined(ROVARI_XOF_TEST_NO_START)
      rovari_bio_ready = 0;
#endif
      break;
    }
  }

  for (c = 0; c < ROVARI_BIO_CORES; c++)
  {
    for (s = 0; s < ROVARI_BIO_SLOTS; s++)
    {
      if (rovari_slot_state[c][s] == ROVARI_SLOT_RUNNING)
      {
        rovari_xof_release(c, s);
      }
    }
  }
}

// Queue the end of a matrix and return
__attribute__((unused))
static void rovari_xof_prefetch(unsigned n, const uint8_t *seed,
                                const uint8_t (*tails)[2], unsigned blocks,
                                unsigned count)
{
  if (!rovari_bio_ready || n == 0 || n > ROVARI_XOF_MAX_STREAMS ||
      blocks == 0 || blocks > ROVARI_XOF_MAX_BLOCKS)
  {
    return;
  }

  if (rovari_xof_pre.active && rovari_xof_pre.n == n &&
      rovari_xof_pre.blocks == blocks &&
      memcmp(rovari_xof_pre.seed, seed, ROVARI_XOF_SEED) == 0 &&
      memcmp(rovari_xof_pre.tails, tails, 2 * n) == 0)
  {
    return;
  }

  if (rovari_xof_pre.active || rovari_xof_running != 0)
  {
    rovari_xof_abandon();

    if (!rovari_bio_ready)
    {
      return;
    }
  }

  rovari_xof_pre.n = n;
  rovari_xof_pre.blocks = blocks;
  rovari_xof_pre.back = n;
  memcpy(rovari_xof_pre.seed, seed, ROVARI_XOF_SEED);
  memcpy(rovari_xof_pre.tails, tails, 2 * n);
  rovari_xof_pre.active = 1;

  if (count > n)
  {
    count = n;
  }

  for (uint32_t round = 0; round < ROVARI_BIO_SLOTS && count != 0; round++)
  {
    for (uint32_t c = 0; c < ROVARI_BIO_CORES && count != 0; c++)
    {
      unsigned idx = rovari_xof_pre.back - 1;

      if (rovari_xof_queue(c, idx, seed, tails[idx], blocks) == 0)
      {
        rovari_xof_pre.back = idx;
        count--;
      }
    }
  }
}

// Run all the streams, returns 0 if good
static int rovari_xof_streams(unsigned n, const uint8_t *seed,
                              const uint8_t (*tails)[2], unsigned blocks,
                              rovari_xof_permute_fn permute,
                              rovari_xof_sink_fn sink, void *arg)
{
  uint64_t cs[25];
  uint8_t cbuf[ROVARI_XOF_MAX_BLOCKS * ROVARI_XOF_RATE];
  unsigned cidx = 0, cblk = 0;
  int cpu_busy = 0;

#if defined(ROVARI_PQ_SCE_KECCAK)
  uint64_t ss[25];
  uint8_t sbuf[ROVARI_XOF_MAX_BLOCKS * ROVARI_XOF_RATE];
  unsigned sidx = 0, sblk = 0;
  int sce_busy = 0;
  int sce_ok = !rovari_sce_keccak_hold;
#endif

  unsigned front = 0, back = n, done = 0;
  uint32_t idle = 0;
  uint32_t c, s;

  if (n == 0 || n > ROVARI_XOF_MAX_STREAMS || blocks == 0 ||
      blocks > ROVARI_XOF_MAX_BLOCKS)
  {
    return -1;
  }

  // Use the queued work if it matches
  if (rovari_xof_pre.active && rovari_xof_pre.n == n &&
      rovari_xof_pre.blocks == blocks &&
      memcmp(rovari_xof_pre.seed, seed, ROVARI_XOF_SEED) == 0 &&
      memcmp(rovari_xof_pre.tails, tails, 2 * n) == 0)
  {
    back = rovari_xof_pre.back;
    rovari_xof_pre.active = 0;
  }
  else if (rovari_xof_pre.active || rovari_xof_running != 0)
  {
    rovari_xof_abandon();
  }

  while (done < n)
  {
    if (rovari_bio_ready)
    {
      // Take finished streams from the cores
      while (rovari_xof_next_done(&c, &s))
      {
        sink(arg, rovari_slot_entry[c][s], rovari_xof_bytes(c, s),
             rovari_xof_state(c, s));
        rovari_xof_release(c, s);
        done++;
        idle = 0;
      }

      for (c = 0; c < ROVARI_BIO_CORES; c++)
      {
        // Give idle cores more work
        if (back - front >= ROVARI_XOF_MIN_LEFT && rovari_xof_core_load(c) == 0)
        {
          if (rovari_xof_queue(c, back - 1, seed, tails[back - 1], blocks) == 0)
          {
            back--;
          }
        }
      }
    }

#if defined(ROVARI_PQ_SCE_KECCAK)
    // Take a block from the SCE
    if (sce_busy && (HASH_FR & 0x01))
    {
      (void)rovari_sce_keccak_finish(ss);
      memcpy(sbuf + sblk * ROVARI_XOF_RATE, ss, ROVARI_XOF_RATE);
      sblk++;
      idle = 0;

      if (sblk == blocks)
      {
        sink(arg, sidx, sbuf, ss);
        sce_busy = 0;
        done++;
      }
      else if (rovari_sce_keccak_start(ss) != 0)
      {
        sce_ok = 0;
        sce_busy = 0;
        rovari_xof_on_cpu(sidx, seed, tails[sidx], blocks, permute, sink, arg);
        done++;
      }
    }

    // Start the next stream on the SCE
    if (sce_ok && !sce_busy && front < back)
    {
      sidx = front++;
      sblk = 0;
      rovari_xof_absorb(ss, seed, tails[sidx]);

      if (rovari_sce_keccak_start(ss) == 0)
      {
        sce_busy = 1;
      }
      else
      {
        sce_ok = 0;
        rovari_xof_on_cpu(sidx, seed, tails[sidx], blocks, permute, sink, arg);
        done++;
      }
    }
#endif

    // Start the next stream on the CPU
    if (!cpu_busy && front < back)
    {
      cidx = front++;
      cblk = 0;
      rovari_xof_absorb(cs, seed, tails[cidx]);
      cpu_busy = 1;
    }

    if (cpu_busy)
    {
      permute(cs);
      memcpy(cbuf + cblk * ROVARI_XOF_RATE, cs, ROVARI_XOF_RATE);
      cblk++;
      idle = 0;

      if (cblk == blocks)
      {
        sink(arg, cidx, cbuf, cs);
        cpu_busy = 0;
        done++;
      }
    }
    else if (++idle > ROVARI_XOF_PATIENCE)
    {
      // Finish on the CPU if the hardware stops
#if defined(ROVARI_PQ_SCE_KECCAK)
      if (sce_busy)
      {
        sce_ok = 0;
        sce_busy = 0;
        rovari_xof_on_cpu(sidx, seed, tails[sidx], blocks, permute, sink, arg);
        done++;
      }
#endif
      for (c = 0; c < ROVARI_BIO_CORES; c++)
      {
        for (s = 0; s < ROVARI_BIO_SLOTS; s++)
        {
          if (rovari_slot_state[c][s] == ROVARI_SLOT_RUNNING)
          {
            unsigned idx = rovari_slot_entry[c][s];

            rovari_xof_on_cpu(idx, seed, tails[idx], blocks, permute, sink, arg);
            rovari_xof_release(c, s);
            done++;
          }
        }
      }

#if !defined(ROVARI_XOF_TEST_NO_START)
      rovari_bio_ready = 0;
#endif
      idle = 0;
    }
  }

  rovari_xof_wipe(cs, sizeof(cs));
  rovari_xof_wipe(cbuf, sizeof(cbuf));

#if defined(ROVARI_PQ_SCE_KECCAK)
  rovari_xof_wipe(ss, sizeof(ss));
  rovari_xof_wipe(sbuf, sizeof(sbuf));

  // Clear the SCE buffers
  if (sce_ok)
  {
    volatile uint32_t *msg = HASH_MSG_BUF;
    volatile uint32_t *hout = HASH_OUT_BUF;

    for (uint32_t i = 0; i < 50; i++)
    {
      msg[i] = 0;
      hout[i] = 0;
    }
  }
#endif

  return 0;
}

#endif
