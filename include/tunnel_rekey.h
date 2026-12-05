/*
 * Tunnel-level Child SA rekey state machine, for libreswan
 *
 * This program is free software; you can redistribute it and/or modify it
 * under the terms of the GNU General Public License as published by the
 * Free Software Foundation; either version 2 of the License, or (at your
 * option) any later version.  See <https://www.gnu.org/licenses/gpl2.txt>.
 *
 * This program is distributed in the hope that it will be useful, but
 * WITHOUT ANY WARRANTY; without even the implied warranty of MERCHANTABILITY
 * or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU General Public License
 * for more details.
 */

#ifndef TUNNEL_REKEY_H
#define TUNNEL_REKEY_H

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#include "deltatime.h"
#include "monotime.h"

/*
 * A tunnel has one current SA.  While negotiating a replacement it
 * additionally has one pending SA.  The switch point is the instant
 * at which the pending SA becomes current; until then every packet
 * uses the current SA.
 */
enum tunnel_rekey_state {
	TUNNEL_REKEY_EMPTY = 0,		/* no SA */
	TUNNEL_REKEY_CURRENT,		/* current SA only */
	TUNNEL_REKEY_RENEGOTIATING,	/* current + pending (not ready) */
	TUNNEL_REKEY_DUAL_SA,		/* current + pending, both usable */
	TUNNEL_REKEY_SWITCHED,		/* pending is current, old is draining */
	TUNNEL_REKEY_DELETED,		/* tunnel was deleted */
};

#define TUNNEL_REKEY_NO_SA UINT64_C(0)

struct tunnel_rekey {
	enum tunnel_rekey_state state;

	/*
	 * Serial numbers are intentionally opaque.  Pluto stores
	 * so_serial_t values here while tests can use any non-zero ID.
	 */
	uint64_t current_sa;
	uint64_t pending_sa;
	uint64_t retiring_sa;

	/*
	 * The current SA's expiry and early-rekey deadline.  The
	 * deadline is computed once when the SA becomes current.
	 */
	monotime_t current_expires;
	monotime_t current_rekey_at;

	/*
	 * The pending SA's expiry/deadline, copied to current at
	 * the switch point.
	 */
	monotime_t pending_expires;
	monotime_t pending_rekey_at;

	/*
	 * The explicit switch point.  Before switch_at packets
	 * select current_sa; at/after it they select pending_sa.
	 * The old SA remains usable until retire_at so that packets
	 * already in flight can still be received.
	 */
	monotime_t switch_at;
	monotime_t retire_at;

	unsigned attempts;
};

void tunnel_rekey_init(struct tunnel_rekey *rekey);
const char *tunnel_rekey_state_name(enum tunnel_rekey_state state);

/*
 * Install the initial/current SA.  This is idempotent for the same SA
 * and can be used when reviving a deleted tunnel.
 */
bool tunnel_rekey_set_current(struct tunnel_rekey *rekey, uint64_t sa,
			      monotime_t expires, deltatime_t configured_margin,
			      monotime_t now);

/*
 * Start negotiating a replacement while keeping the current SA
 * untouched.  Returns false when a replacement is already in flight
 * or the current/pending pair is invalid.
 */
bool tunnel_rekey_start(struct tunnel_rekey *rekey, uint64_t sa,
			monotime_t expires, deltatime_t configured_margin,
			monotime_t now);

/*
 * The new SA (inbound and outbound) is installed.  Move to DUAL_SA
 * and arm the switch point.  Both SAs are usable in this state.
 */
bool tunnel_rekey_pending_ready(struct tunnel_rekey *rekey, uint64_t sa,
				monotime_t expires, deltatime_t configured_margin,
				monotime_t now);

/*
 * At/after switch_at promote the pending SA.  The old SA moves to
 * retiring_sa and remains usable through retire_grace.  Before
 * switch_at this is a no-op.
 */
bool tunnel_rekey_switch(struct tunnel_rekey *rekey, monotime_t now,
			 deltatime_t retire_grace);

/*
 * New SA negotiation/installation failed.  Discard only the pending
 * SA; the current SA is preserved.  Returns true when the state
 * changed from a pending state back to CURRENT.
 */
bool tunnel_rekey_pending_failed(struct tunnel_rekey *rekey, uint64_t sa);

enum tunnel_rekey_deletion {
	TUNNEL_REKEY_DELETION_NONE,
	TUNNEL_REKEY_DELETION_PENDING_FAILED,
	TUNNEL_REKEY_DELETION_OLD_RETIRED,
	TUNNEL_REKEY_DELETION_TUNNEL_GONE,
};

/*
 * Reconcile a deleted Child SA with the tunnel binding.  Deleting a
 * pending SA is treated as a failed renegotiation; deleting the
 * current SA removes the tunnel; deleting the draining SA completes
 * the switch.
 */
enum tunnel_rekey_deletion tunnel_rekey_sa_deleted(struct tunnel_rekey *rekey,
						   uint64_t sa);

void tunnel_rekey_deleted(struct tunnel_rekey *rekey);

/*
 * The SA selected for traffic at exactly NOW.  This is useful at the
 * switch instant: after switch_at, new packets use the new SA while
 * both SPIs remain usable.
 */
uint64_t tunnel_rekey_sa_for_packet(const struct tunnel_rekey *rekey,
				    monotime_t now);

bool tunnel_rekey_sa_is_usable(const struct tunnel_rekey *rekey, uint64_t sa,
			       monotime_t now);

/*
 * Early trigger calculation.  A configured margin is honoured when
 * it leaves room before expiry.  Otherwise half the lifetime is used,
 * ensuring the trigger is never left until expiry (the old
 * lifetime<=margin bug).
 */
deltatime_t tunnel_rekey_lead_time(deltatime_t lifetime,
				   deltatime_t configured_margin);

bool tunnel_rekey_is_due(const struct tunnel_rekey *rekey, monotime_t now);

/*
 * Allocation-free batch scan used by the 10k-tunnel rekey timer.
 * Writes at most MAX_DUE indices and returns the number found.
 */
size_t tunnel_rekey_find_due(const struct tunnel_rekey *tunnels, size_t nr,
			     monotime_t now, size_t *due, size_t max_due);

#endif
