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

#include "tunnel_rekey.h"

/*
 * Keep the switch point away from zero even for very short-lived
 * test tunnels.  The deadline is clamped below the SA lifetime.
 */
#define TUNNEL_REKEY_MIN_LEAD_SECONDS 1

void tunnel_rekey_init(struct tunnel_rekey *rekey)
{
	*rekey = (struct tunnel_rekey) {
		.state = TUNNEL_REKEY_EMPTY,
		.current_sa = TUNNEL_REKEY_NO_SA,
		.pending_sa = TUNNEL_REKEY_NO_SA,
		.retiring_sa = TUNNEL_REKEY_NO_SA,
		.current_expires = monotime_epoch,
		.current_rekey_at = monotime_epoch,
		.pending_expires = monotime_epoch,
		.pending_rekey_at = monotime_epoch,
		.switch_at = monotime_epoch,
		.retire_at = monotime_epoch,
	};
}

const char *tunnel_rekey_state_name(enum tunnel_rekey_state state)
{
	switch (state) {
	case TUNNEL_REKEY_EMPTY: return "EMPTY";
	case TUNNEL_REKEY_CURRENT: return "CURRENT";
	case TUNNEL_REKEY_RENEGOTIATING: return "RENEGOTIATING";
	case TUNNEL_REKEY_DUAL_SA: return "DUAL_SA";
	case TUNNEL_REKEY_SWITCHED: return "SWITCHED";
	case TUNNEL_REKEY_DELETED: return "DELETED";
	}
	return "UNKNOWN";
}

deltatime_t tunnel_rekey_lead_time(deltatime_t lifetime,
				   deltatime_t configured_margin)
{
	if (!lifetime.is_set) {
		return deltatime_zero;
	}

	intmax_t lifetime_secs = deltasecs(lifetime);
	if (lifetime_secs <= 0) {
		return deltatime_zero;
	}

	deltatime_t minimum = deltatime_from_seconds(TUNNEL_REKEY_MIN_LEAD_SECONDS);
	deltatime_t seconds = deltatime_from_seconds(lifetime_secs);
	deltatime_t lead = configured_margin;
	if (!lead.is_set || deltasecs(lead) <= 0) {
		/* Use 10%, but never less than one second. */
		lead = deltatime_scale(seconds, 1, 10);
	}

	/*
	 * If the margin is at least the lifetime the old code scheduled
	 * the rekey at expiry.  Use half the lifetime instead so that
	 * there is still time to negotiate and switch.
	 */
	if (deltatime_cmp(lead, >=, seconds)) {
		lead = deltatime_scale(seconds, 1, 2);
	}

	if (deltatime_cmp(lead, <, minimum)) {
		lead = deltatime_min(minimum, seconds);
	}

	/*
	 * Never schedule the trigger after expiry.  For one-second
	 * lifetimes this degenerates to an immediate trigger.
	 */
	if (deltatime_cmp(lead, >=, seconds)) {
		lead = seconds;
	}

	return lead;
}

static void set_deadline(monotime_t expires, deltatime_t configured_margin,
			 monotime_t now, monotime_t *rekey_at)
{
	if (is_monotime_epoch(expires)) {
		*rekey_at = monotime_epoch;
		return;
	}

	deltatime_t lifetime = monotime_diff(expires, now);
	deltatime_t lead = tunnel_rekey_lead_time(lifetime, configured_margin);
	monotime_t deadline = monotime_sub(expires, lead);
	if (monotime_cmp(deadline, <, now)) {
		deadline = now;
	}
	*rekey_at = deadline;
}

static void clear_pending(struct tunnel_rekey *rekey)
{
	rekey->pending_sa = TUNNEL_REKEY_NO_SA;
	rekey->pending_expires = monotime_epoch;
	rekey->pending_rekey_at = monotime_epoch;
	rekey->switch_at = monotime_epoch;
	rekey->retire_at = monotime_epoch;
}

bool tunnel_rekey_set_current(struct tunnel_rekey *rekey, uint64_t sa,
			      monotime_t expires, deltatime_t configured_margin,
			      monotime_t now)
{
	if (sa == TUNNEL_REKEY_NO_SA) {
		return false;
	}
	if (rekey->state == TUNNEL_REKEY_RENEGOTIATING ||
	    rekey->state == TUNNEL_REKEY_DUAL_SA) {
		return false;
	}
	if (rekey->state == TUNNEL_REKEY_CURRENT &&
	    rekey->current_sa == sa) {
		return true;
	}

	rekey->state = TUNNEL_REKEY_CURRENT;
	rekey->current_sa = sa;
	rekey->current_expires = expires;
	set_deadline(expires, configured_margin, now, &rekey->current_rekey_at);
	rekey->retiring_sa = TUNNEL_REKEY_NO_SA;
	rekey->retire_at = monotime_epoch;
	rekey->attempts = 0;
	clear_pending(rekey);
	return true;
}

bool tunnel_rekey_start(struct tunnel_rekey *rekey, uint64_t sa,
			monotime_t expires, deltatime_t configured_margin,
			monotime_t now)
{
	if (rekey->state != TUNNEL_REKEY_CURRENT ||
	    rekey->current_sa == TUNNEL_REKEY_NO_SA ||
	    sa == TUNNEL_REKEY_NO_SA ||
	    sa == rekey->current_sa) {
		return false;
	}

	rekey->state = TUNNEL_REKEY_RENEGOTIATING;
	rekey->pending_sa = sa;
	rekey->pending_expires = expires;
	set_deadline(expires, configured_margin, now, &rekey->pending_rekey_at);
	rekey->switch_at = monotime_epoch;
	rekey->retire_at = monotime_epoch;
	return true;
}

bool tunnel_rekey_pending_ready(struct tunnel_rekey *rekey, uint64_t sa,
				monotime_t expires, deltatime_t configured_margin,
				monotime_t now)
{
	if (sa == TUNNEL_REKEY_NO_SA || sa == rekey->current_sa) {
		return false;
	}

	/*
	 * Normal path: start() was called when the CREATE_CHILD_SA
	 * exchange was submitted.  Also accept a child that appeared
	 * without start(), for instance while crossing streams.
	 */
	if (rekey->state == TUNNEL_REKEY_SWITCHED) {
		return false;
	}
	if (rekey->state != TUNNEL_REKEY_RENEGOTIATING &&
	    rekey->state != TUNNEL_REKEY_CURRENT) {
		return false;
	}
	if (rekey->state == TUNNEL_REKEY_RENEGOTIATING &&
	    rekey->pending_sa != sa) {
		return false;
	}

	rekey->state = TUNNEL_REKEY_DUAL_SA;
	rekey->pending_sa = sa;
	rekey->pending_expires = expires;
	set_deadline(expires, configured_margin, now, &rekey->pending_rekey_at);

	/*
	 * Both kernel SAs are installed before this point.  The switch
	 * point is explicit and is normally NOW, but the API still
	 * permits the caller to observe DUAL_SA before calling
	 * tunnel_rekey_switch().
	 */
	rekey->switch_at = now;
	rekey->retire_at = monotime_epoch;
	return true;
}

bool tunnel_rekey_switch(struct tunnel_rekey *rekey, monotime_t now,
			 deltatime_t retire_grace)
{
	if (rekey->state != TUNNEL_REKEY_DUAL_SA ||
	    rekey->pending_sa == TUNNEL_REKEY_NO_SA ||
	    monotime_cmp(now, <, rekey->switch_at)) {
		return false;
	}

	rekey->retiring_sa = rekey->current_sa;
	rekey->current_sa = rekey->pending_sa;
	rekey->current_expires = rekey->pending_expires;
	rekey->current_rekey_at = rekey->pending_rekey_at;

	rekey->pending_sa = TUNNEL_REKEY_NO_SA;
	rekey->pending_expires = monotime_epoch;
	rekey->pending_rekey_at = monotime_epoch;
	rekey->retire_at = monotime_add(now, retire_grace);
	rekey->state = TUNNEL_REKEY_SWITCHED;
	rekey->attempts = 0;
	return true;
}

bool tunnel_rekey_pending_failed(struct tunnel_rekey *rekey, uint64_t sa)
{
	if (rekey->pending_sa == TUNNEL_REKEY_NO_SA ||
	    rekey->pending_sa != sa) {
		return false;
	}

	clear_pending(rekey);
	if (rekey->current_sa == TUNNEL_REKEY_NO_SA) {
		rekey->state = TUNNEL_REKEY_DELETED;
	} else {
		rekey->state = TUNNEL_REKEY_CURRENT;
	}
	rekey->attempts++;
	return true;
}

enum tunnel_rekey_deletion tunnel_rekey_sa_deleted(struct tunnel_rekey *rekey,
						   uint64_t sa)
{
	if (sa == TUNNEL_REKEY_NO_SA) {
		return TUNNEL_REKEY_DELETION_NONE;
	}

	if (sa == rekey->pending_sa) {
		tunnel_rekey_pending_failed(rekey, sa);
		return TUNNEL_REKEY_DELETION_PENDING_FAILED;
	}

	if (sa == rekey->retiring_sa) {
		rekey->retiring_sa = TUNNEL_REKEY_NO_SA;
		rekey->retire_at = monotime_epoch;
		if (rekey->current_sa != TUNNEL_REKEY_NO_SA) {
			rekey->state = TUNNEL_REKEY_CURRENT;
		}
		return TUNNEL_REKEY_DELETION_OLD_RETIRED;
	}

	if (sa == rekey->current_sa) {
		tunnel_rekey_deleted(rekey);
		return TUNNEL_REKEY_DELETION_TUNNEL_GONE;
	}

	return TUNNEL_REKEY_DELETION_NONE;
}

void tunnel_rekey_deleted(struct tunnel_rekey *rekey)
{
	rekey->state = TUNNEL_REKEY_DELETED;
	rekey->current_sa = TUNNEL_REKEY_NO_SA;
	rekey->pending_sa = TUNNEL_REKEY_NO_SA;
	rekey->retiring_sa = TUNNEL_REKEY_NO_SA;
	rekey->current_expires = monotime_epoch;
	rekey->current_rekey_at = monotime_epoch;
	clear_pending(rekey);
}

uint64_t tunnel_rekey_sa_for_packet(const struct tunnel_rekey *rekey,
				    monotime_t now)
{
	switch (rekey->state) {
	case TUNNEL_REKEY_RENEGOTIATING:
	case TUNNEL_REKEY_CURRENT:
		return rekey->current_sa;
	case TUNNEL_REKEY_DUAL_SA:
		/* Switch atomically at the recorded point. */
		if (monotime_cmp(now, >=, rekey->switch_at)) {
			return rekey->pending_sa;
		}
		return rekey->current_sa;
	case TUNNEL_REKEY_SWITCHED:
		return rekey->current_sa;
	case TUNNEL_REKEY_EMPTY:
	case TUNNEL_REKEY_DELETED:
		return TUNNEL_REKEY_NO_SA;
	}
	return TUNNEL_REKEY_NO_SA;
}

bool tunnel_rekey_sa_is_usable(const struct tunnel_rekey *rekey, uint64_t sa,
			       monotime_t now)
{
	if (sa == TUNNEL_REKEY_NO_SA) {
		return false;
	}

	if (sa == rekey->current_sa) {
		return true;
	}

	if (rekey->state == TUNNEL_REKEY_DUAL_SA &&
	    sa == rekey->pending_sa) {
		return true;
	}

	if (rekey->state == TUNNEL_REKEY_SWITCHED &&
	    sa == rekey->retiring_sa) {
		/*
		 * Keep accepting packets on the old SPI until the
		 * explicit retire point.  The kernel state is deleted
		 * by the caller at that point.
		 */
		return (!is_monotime_epoch(rekey->retire_at) &&
			monotime_cmp(now, <, rekey->retire_at));
	}

	return false;
}

bool tunnel_rekey_is_due(const struct tunnel_rekey *rekey, monotime_t now)
{
	if (rekey->state != TUNNEL_REKEY_CURRENT ||
	    rekey->current_sa == TUNNEL_REKEY_NO_SA ||
	    is_monotime_epoch(rekey->current_rekey_at)) {
		return false;
	}

	return monotime_cmp(rekey->current_rekey_at, <=, now);
}

size_t tunnel_rekey_find_due(const struct tunnel_rekey *tunnels, size_t nr,
			     monotime_t now, size_t *due, size_t max_due)
{
	size_t found = 0;
	for (size_t i = 0; i < nr; i++) {
		if (!tunnel_rekey_is_due(&tunnels[i], now)) {
			continue;
		}
		if (found < max_due) {
			due[found] = i;
		}
		found++;
	}
	return found;
}
