#include "defs.h"
#include "connections.h"
#include "state.h"
#include "timer.h"
#include "log.h"
#include "tunnel_rekey_pluto.h"

#define TUNNEL_REKEY_RETRY_MAX_SECONDS 30

static monotime_t child_expiry(const struct child_sa *child)
{
	const struct state_event *lifetime = st_v2_lifetime_event(&child->sa);
	return (lifetime == NULL ? monotime_epoch : lifetime->ev_time);
}

static struct state *current_tunnel_state(const struct connection *c)
{
	if (c->tunnel_rekey.current_sa == TUNNEL_REKEY_NO_SA) {
		return NULL;
	}
	return state_by_serialno(c->tunnel_rekey.current_sa);
}

static bool adopt_current(struct connection *c, struct child_sa *current)
{
	if (current == NULL || !IS_CHILD_SA_ESTABLISHED(&current->sa)) {
		return false;
	}

	struct tunnel_rekey *rekey = &c->tunnel_rekey;
	if (rekey->state == TUNNEL_REKEY_RENEGOTIATING ||
	    rekey->state == TUNNEL_REKEY_DUAL_SA) {
		return false;
	}
	if (rekey->state == TUNNEL_REKEY_CURRENT &&
	    rekey->current_sa == current->sa.st_serialno) {
		return true;
	}

	return tunnel_rekey_set_current(rekey, current->sa.st_serialno,
					child_expiry(current),
					current->sa.st_replace_margin, mononow());
}

void tunnel_rekey_connection_init(struct connection *c)
{
	tunnel_rekey_init(&c->tunnel_rekey);
}

void tunnel_rekey_connection_deleted(struct connection *c)
{
	if (c->tunnel_rekey.state != TUNNEL_REKEY_DELETED) {
		ldbg(c->logger, "tunnel rekey state %s -> DELETED",
		     tunnel_rekey_state_name(c->tunnel_rekey.state));
	}
	tunnel_rekey_deleted(&c->tunnel_rekey);
}

bool tunnel_rekey_should_start(struct connection *c, so_serial_t current,
			       where_t where)
{
	struct tunnel_rekey *rekey = &c->tunnel_rekey;
	if (rekey->state == TUNNEL_REKEY_RENEGOTIATING ||
	    rekey->state == TUNNEL_REKEY_DUAL_SA) {
		llog(RC_LOG, c->logger,
		     "not starting another renegotiation; tunnel is in %s state "PRI_WHERE,
		     tunnel_rekey_state_name(rekey->state),
		     pri_where(where));
		return false;
	}

	if (rekey->state == TUNNEL_REKEY_EMPTY) {
		struct state *st = state_by_serialno(current);
		if (st == NULL || !IS_CHILD_SA_ESTABLISHED(st)) {
			return false;
		}
		PEXPECT(c->logger, IS_CHILD_SA(st));
		if (!adopt_current(c, pexpect_child_sa(st))) {
			return false;
		}
	}

	if (rekey->current_sa != current) {
		llog(RC_LOG, c->logger,
		     "not starting stale renegotiation for "PRI_SO"; current Child SA is "PRI_SO" "PRI_WHERE,
		     pri_so(current), pri_so((so_serial_t)rekey->current_sa),
		     pri_where(where));
		return false;
	}

	return rekey->state == TUNNEL_REKEY_CURRENT;
}

void tunnel_rekey_started(struct connection *c, struct child_sa *pending)
{
	struct tunnel_rekey *rekey = &c->tunnel_rekey;
	if (!PEXPECT(c->logger, pending != NULL)) {
		return;
	}

	so_serial_t pending_sa = pending->sa.st_serialno;
	if (!tunnel_rekey_start(rekey, pending_sa, monotime_epoch,
				c->config->sa_rekey_margin, mononow())) {
		llog_pexpect(c->logger, HERE,
			     "failed to bind pending Child SA "PRI_SO" in tunnel rekey state %s",
			     pri_so(pending_sa),
			     tunnel_rekey_state_name(rekey->state));
		return;
	}

	ldbg(c->logger,
	     "tunnel rekey state %s: current "PRI_SO", pending "PRI_SO,
	     tunnel_rekey_state_name(rekey->state),
	     pri_so((so_serial_t)rekey->current_sa),
	     pri_so((so_serial_t)rekey->pending_sa));
}

void tunnel_rekey_child_established(struct connection *c, struct child_sa *child)
{
	struct tunnel_rekey *rekey = &c->tunnel_rekey;
	monotime_t now = mononow();
	monotime_t expires = child_expiry(child);
	deltatime_t margin = child->sa.st_replace_margin;
	so_serial_t predecessor = child->sa.st_v2_rekey_pred;

	if (predecessor == SOS_NOBODY) {
		if (!tunnel_rekey_set_current(rekey, child->sa.st_serialno,
					      expires, margin, now)) {
			llog_pexpect(c->logger, HERE,
				     "failed to install initial tunnel current SA "PRI_SO" in state %s",
				     pri_so(child->sa.st_serialno),
				     tunnel_rekey_state_name(rekey->state));
			return;
		}
		ldbg(c->logger, "tunnel rekey state CURRENT: current "PRI_SO,
		     pri_so((so_serial_t)rekey->current_sa));
		return;
	}

	/*
	 * If the old tunnel was deleted while the replacement was
	 * still completing, the new SA is now the only candidate.
	 */
	if (rekey->state == TUNNEL_REKEY_DELETED) {
		if (tunnel_rekey_set_current(rekey, child->sa.st_serialno,
					     expires, margin, now)) {
			llog(RC_LOG, c->logger,
			     "tunnel rekey recovered with Child SA "PRI_SO" after old SA deletion",
			     pri_so(child->sa.st_serialno));
		}
		return;
	}

	/*
	 * The predecessor may have expired while negotiation was
	 * running.  It is still the current SA by design.
	 */
	if (rekey->state == TUNNEL_REKEY_EMPTY ||
	    (rekey->state == TUNNEL_REKEY_CURRENT &&
	     rekey->current_sa != predecessor)) {
		struct state *old = state_by_serialno(predecessor);
		if (old != NULL && IS_CHILD_SA_ESTABLISHED(old)) {
			adopt_current(c, pexpect_child_sa(old));
		}
	}

	if (!tunnel_rekey_pending_ready(rekey, child->sa.st_serialno,
					expires, margin, now)) {
		llog_pexpect(c->logger, HERE,
			     "new Child SA "PRI_SO" does not fit tunnel rekey state %s (current "PRI_SO", pending "PRI_SO")",
			     pri_so(child->sa.st_serialno),
			     tunnel_rekey_state_name(rekey->state),
			     pri_so((so_serial_t)rekey->current_sa),
			     pri_so((so_serial_t)rekey->pending_sa));
		return;
	}

	ldbg(c->logger,
	     "tunnel rekey state %s: current "PRI_SO", pending "PRI_SO", switch at %jd",
	     tunnel_rekey_state_name(rekey->state),
	     pri_so((so_serial_t)rekey->current_sa),
	     pri_so((so_serial_t)rekey->pending_sa),
	     monosecs(rekey->switch_at));

	so_serial_t old_sa = rekey->current_sa;
	so_serial_t new_sa = rekey->pending_sa;
	if (!tunnel_rekey_switch(rekey, now, EXPIRE_OLD_SA_DELAY)) {
		llog_pexpect(c->logger, HERE,
			     "switch point not reached for Child SA "PRI_SO" (now %jd)",
			     pri_so(new_sa), monosecs(now));
		return;
	}

	llog(RC_LOG, c->logger,
	     "tunnel switched from Child SA "PRI_SO" to "PRI_SO"; old SA remains valid for %jds",
	     pri_so(old_sa), pri_so(new_sa),
	     deltasecs(EXPIRE_OLD_SA_DELAY));
}

static deltatime_t retry_delay(unsigned attempts)
{
	unsigned shift = attempts;
	if (shift > 5) {
		shift = 5;
	}
	unsigned seconds = 1U << shift;
	if (seconds > TUNNEL_REKEY_RETRY_MAX_SECONDS) {
		seconds = TUNNEL_REKEY_RETRY_MAX_SECONDS;
	}
	return deltatime_from_seconds(seconds);
}

void tunnel_rekey_child_deleted(struct state *st, where_t where)
{
	if (!IS_CHILD_SA(st) || st->st_ike_version < IKEv2) {
		return;
	}

	struct connection *c = st->st_connection;
	struct tunnel_rekey *rekey = &c->tunnel_rekey;
	enum tunnel_rekey_deletion deletion =
		tunnel_rekey_sa_deleted(rekey, st->st_serialno);

	switch (deletion) {
	case TUNNEL_REKEY_DELETION_NONE:
		return;
	case TUNNEL_REKEY_DELETION_OLD_RETIRED:
		ldbg(c->logger,
		     "tunnel rekey state %s: retired old Child SA "PRI_SO,
		     tunnel_rekey_state_name(rekey->state),
		     pri_so(st->st_serialno));
		return;
	case TUNNEL_REKEY_DELETION_PENDING_FAILED:
	{
		struct state *current = current_tunnel_state(c);
		if (current == NULL || !IS_CHILD_SA_ESTABLISHED(current)) {
			llog(RC_LOG, c->logger,
			     "pending Child SA "PRI_SO" failed; no current SA remains "PRI_WHERE,
			     pri_so(st->st_serialno), pri_where(where));
			return;
		}

		deltatime_t delay = retry_delay(rekey->attempts);
		event_delete(EVENT_v2_REKEY, current);
		event_schedule(EVENT_v2_REKEY, delay, current);
		llog(RC_LOG, c->logger,
		     "pending Child SA "PRI_SO" failed; preserving current Child SA "PRI_SO" and retrying in %jds "PRI_WHERE,
		     pri_so(st->st_serialno),
		     pri_so((so_serial_t)rekey->current_sa),
		     deltasecs(delay), pri_where(where));
		return;
	}
	case TUNNEL_REKEY_DELETION_TUNNEL_GONE:
		llog(RC_LOG, c->logger,
		     "current tunnel Child SA "PRI_SO" deleted; tunnel rekey state %s "PRI_WHERE,
		     pri_so(st->st_serialno),
		     tunnel_rekey_state_name(rekey->state),
		     pri_where(where));
		return;
	}
}
