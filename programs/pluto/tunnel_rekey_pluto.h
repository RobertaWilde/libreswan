#ifndef TUNNEL_REKEY_PLUTO_H
#define TUNNEL_REKEY_PLUTO_H

#include "defs.h"

struct connection;
struct child_sa;
struct state;

void tunnel_rekey_connection_init(struct connection *c);
void tunnel_rekey_connection_deleted(struct connection *c);

bool tunnel_rekey_should_start(struct connection *c, so_serial_t current,
			       where_t where);
void tunnel_rekey_started(struct connection *c, struct child_sa *pending);

void tunnel_rekey_child_established(struct connection *c, struct child_sa *child);
void tunnel_rekey_child_deleted(struct state *st, where_t where);

#endif
