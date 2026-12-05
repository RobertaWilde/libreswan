#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "deltatime.h"
#include "monotime.h"
#include "tunnel_rekey.h"

static unsigned failures;

#define CHECK(COND)							\
	do {								\
		if (!(COND)) {						\
			fprintf(stderr, "FAIL %s:%d: %s\n",		\
				__FILE__, __LINE__, #COND);		\
			failures++;					\
		}							\
	} while (0)

static void check_early_trigger(void)
{
	CHECK(deltasecs(tunnel_rekey_lead_time(
			deltatime_from_seconds(3600),
			deltatime_from_seconds(540))) == 540);
	CHECK(deltasecs(tunnel_rekey_lead_time(
			deltatime_from_seconds(10),
			deltatime_from_seconds(20))) == 5);
	CHECK(deltasecs(tunnel_rekey_lead_time(
			deltatime_from_seconds(10),
			deltatime_from_seconds(0))) == 1);
	CHECK(deltasecs(tunnel_rekey_lead_time(
			deltatime_from_seconds(1),
			deltatime_from_seconds(10))) == 1);
}

static void check_early_trigger_deadline(void)
{
	struct tunnel_rekey rekey;
	tunnel_rekey_init(&rekey);

	monotime_t now = monotime_from_seconds(1000);
	monotime_t expires = monotime_add(now, deltatime_from_seconds(100));
	CHECK(tunnel_rekey_set_current(&rekey, 1, expires,
				      deltatime_from_seconds(20), now));
	CHECK(rekey.state == TUNNEL_REKEY_CURRENT);
	CHECK(!tunnel_rekey_is_due(&rekey, now));
	CHECK(tunnel_rekey_is_due(&rekey,
		monotime_add(now, deltatime_from_seconds(80))));
}

static void check_failed_new_sa_keeps_old(void)
{
	struct tunnel_rekey rekey;
	tunnel_rekey_init(&rekey);

	monotime_t now = monotime_from_seconds(2000);
	monotime_t expires = monotime_add(now, deltatime_from_seconds(100));
	CHECK(tunnel_rekey_set_current(&rekey, 1, expires,
				      deltatime_from_seconds(20), now));
	CHECK(tunnel_rekey_start(&rekey, 2, expires,
				deltatime_from_seconds(20), now));
	CHECK(rekey.state == TUNNEL_REKEY_RENEGOTIATING);
	CHECK(tunnel_rekey_sa_for_packet(&rekey, now) == 1);
	CHECK(!tunnel_rekey_sa_is_usable(&rekey, 2, now));

	CHECK(tunnel_rekey_sa_deleted(&rekey, 2) ==
	      TUNNEL_REKEY_DELETION_PENDING_FAILED);
	CHECK(rekey.state == TUNNEL_REKEY_CURRENT);
	CHECK(rekey.current_sa == 1);
	CHECK(rekey.pending_sa == TUNNEL_REKEY_NO_SA);
	CHECK(tunnel_rekey_sa_for_packet(&rekey, now) == 1);
	CHECK(rekey.attempts == 1);
}

static void check_dual_sa_and_switch_point(void)
{
	struct tunnel_rekey rekey;
	tunnel_rekey_init(&rekey);

	monotime_t now = monotime_from_seconds(3000);
	monotime_t expires = monotime_add(now, deltatime_from_seconds(100));
	CHECK(tunnel_rekey_set_current(&rekey, 1, expires,
				      deltatime_from_seconds(20), now));
	CHECK(tunnel_rekey_start(&rekey, 2, expires,
				deltatime_from_seconds(20), now));
	CHECK(tunnel_rekey_pending_ready(&rekey, 2, expires,
					deltatime_from_seconds(20), now));
	CHECK(rekey.state == TUNNEL_REKEY_DUAL_SA);

	/* Both SAs are valid while waiting for the switch point. */
	CHECK(tunnel_rekey_sa_is_usable(&rekey, 1, now));
	CHECK(tunnel_rekey_sa_is_usable(&rekey, 2, now));

	/* Just before the point traffic stays on the old SA. */
	CHECK(tunnel_rekey_sa_for_packet(&rekey,
		monotime_sub(now, deltatime_from_seconds(1))) == 1);
	/* At the point traffic atomically moves to the new SA. */
	CHECK(tunnel_rekey_sa_for_packet(&rekey, now) == 2);

	CHECK(tunnel_rekey_switch(&rekey, now, deltatime_from_seconds(2)));
	CHECK(rekey.state == TUNNEL_REKEY_SWITCHED);
	CHECK(rekey.current_sa == 2);
	CHECK(rekey.retiring_sa == 1);
	CHECK(tunnel_rekey_sa_for_packet(&rekey, now) == 2);

	/* Packets already in flight on the old SA remain acceptable. */
	CHECK(tunnel_rekey_sa_is_usable(&rekey, 1,
		monotime_add(now, deltatime_from_seconds(1))));
	CHECK(!tunnel_rekey_sa_is_usable(&rekey, 1,
		monotime_add(now, deltatime_from_seconds(3))));

	CHECK(tunnel_rekey_sa_deleted(&rekey, 1) ==
	      TUNNEL_REKEY_DELETION_OLD_RETIRED);
	CHECK(rekey.state == TUNNEL_REKEY_CURRENT);
	CHECK(rekey.current_sa == 2);
}

static void check_dual_sa_failure_keeps_old(void)
{
	struct tunnel_rekey rekey;
	tunnel_rekey_init(&rekey);

	monotime_t now = monotime_from_seconds(3500);
	monotime_t expires = monotime_add(now, deltatime_from_seconds(100));
	CHECK(tunnel_rekey_set_current(&rekey, 1, expires,
				      deltatime_from_seconds(20), now));
	CHECK(tunnel_rekey_start(&rekey, 2, expires,
				deltatime_from_seconds(20), now));
	CHECK(tunnel_rekey_pending_ready(&rekey, 2, expires,
					deltatime_from_seconds(20), now));
	CHECK(rekey.state == TUNNEL_REKEY_DUAL_SA);

	/* Failure before the switch point discards only the new SA. */
	CHECK(tunnel_rekey_sa_deleted(&rekey, 2) ==
	      TUNNEL_REKEY_DELETION_PENDING_FAILED);
	CHECK(rekey.state == TUNNEL_REKEY_CURRENT);
	CHECK(rekey.current_sa == 1);
	CHECK(tunnel_rekey_sa_for_packet(&rekey, now) == 1);
}

static void check_tunnel_deleted(void)
{
	struct tunnel_rekey rekey;
	tunnel_rekey_init(&rekey);

	monotime_t now = monotime_from_seconds(4000);
	monotime_t expires = monotime_add(now, deltatime_from_seconds(100));
	CHECK(tunnel_rekey_set_current(&rekey, 1, expires,
				      deltatime_from_seconds(20), now));
	CHECK(tunnel_rekey_start(&rekey, 2, expires,
				deltatime_from_seconds(20), now));
	CHECK(tunnel_rekey_sa_deleted(&rekey, 1) ==
	      TUNNEL_REKEY_DELETION_TUNNEL_GONE);
	CHECK(rekey.state == TUNNEL_REKEY_DELETED);
	CHECK(rekey.current_sa == TUNNEL_REKEY_NO_SA);
	CHECK(rekey.pending_sa == TUNNEL_REKEY_NO_SA);
	CHECK(tunnel_rekey_sa_for_packet(&rekey, now) == TUNNEL_REKEY_NO_SA);

	/* A replacement that completes after deletion becomes current. */
	CHECK(tunnel_rekey_set_current(&rekey, 2, expires,
				      deltatime_from_seconds(20), now));
	CHECK(rekey.state == TUNNEL_REKEY_CURRENT);
	CHECK(rekey.current_sa == 2);
}

static void check_tunnel_deleted_while_draining(void)
{
	struct tunnel_rekey rekey;
	tunnel_rekey_init(&rekey);

	monotime_t now = monotime_from_seconds(4500);
	monotime_t expires = monotime_add(now, deltatime_from_seconds(100));
	CHECK(tunnel_rekey_set_current(&rekey, 1, expires,
				      deltatime_from_seconds(20), now));
	CHECK(tunnel_rekey_start(&rekey, 2, expires,
				deltatime_from_seconds(20), now));
	CHECK(tunnel_rekey_pending_ready(&rekey, 2, expires,
					deltatime_from_seconds(20), now));
	CHECK(tunnel_rekey_switch(&rekey, now, deltatime_from_seconds(2)));
	CHECK(tunnel_rekey_sa_deleted(&rekey, 2) ==
	      TUNNEL_REKEY_DELETION_TUNNEL_GONE);
	CHECK(rekey.state == TUNNEL_REKEY_DELETED);
	CHECK(rekey.current_sa == TUNNEL_REKEY_NO_SA);
	CHECK(rekey.retiring_sa == TUNNEL_REKEY_NO_SA);
}

static void check_10000_tunnel_scan(void)
{
	enum { TUNNELS = 10000 };
	struct tunnel_rekey *rekeys = calloc(TUNNELS, sizeof(*rekeys));
	if (rekeys == NULL) {
		fprintf(stderr, "FAIL: calloc(%d)\n", TUNNELS);
		failures++;
		return;
	}

	monotime_t now = monotime_from_seconds(5000);
	for (size_t i = 0; i < TUNNELS; i++) {
		monotime_t expires = monotime_add(now,
						 deltatime_from_seconds(100));
		tunnel_rekey_init(&rekeys[i]);
		CHECK(tunnel_rekey_set_current(&rekeys[i], i + 1, expires,
					      deltatime_from_seconds(20), now));
	}

	size_t *due = calloc(TUNNELS, sizeof(*due));
	if (due == NULL) {
		free(rekeys);
		fprintf(stderr, "FAIL: calloc due\n");
		failures++;
		return;
	}

	monotime_t scan_at = monotime_add(now, deltatime_from_seconds(80));
	struct timespec before, after;
	clock_gettime(CLOCK_MONOTONIC, &before);
	size_t found = tunnel_rekey_find_due(rekeys, TUNNELS, scan_at,
					    due, TUNNELS);
	clock_gettime(CLOCK_MONOTONIC, &after);

	long elapsed_us = (after.tv_sec - before.tv_sec) * 1000000L +
			  (after.tv_nsec - before.tv_nsec) / 1000L;
	printf("10000 tunnel rekey scan: %zu due in %ld us\n", found, elapsed_us);
	CHECK(found == TUNNELS);
	CHECK(elapsed_us < 500000);

	free(due);
	free(rekeys);
}

int main(void)
{
	check_early_trigger();
	check_early_trigger_deadline();
	check_failed_new_sa_keeps_old();
	check_dual_sa_and_switch_point();
	check_dual_sa_failure_keeps_old();
	check_tunnel_deleted();
	check_tunnel_deleted_while_draining();
	check_10000_tunnel_scan();

	if (failures != 0) {
		fprintf(stderr, "%u tunnel rekey checks failed\n", failures);
		return 1;
	}
	printf("tunnel rekey checks passed\n");
	return 0;
}
