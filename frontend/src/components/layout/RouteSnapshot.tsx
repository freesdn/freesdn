// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useContext, useState, type ReactNode } from 'react';
import { UNSAFE_LocationContext, UNSAFE_RouteContext } from 'react-router-dom';
import { useIsPresent } from 'framer-motion';

/**
 * Keeps a page that is fading out on the address it was shown for.
 *
 * The page transition keeps the old page on screen for its exit animation, but that page sat under the router
 * contexts of the NEW address: a site page saw no site id while it faded out, and its "malformed id" guard sent
 * every link out of it (a device, an agent) to the site list instead. While present the page reads the live
 * contexts (a URL-driven tab still updates it); once it starts to leave it keeps the last ones it had.
 */
export function RouteSnapshot({ children }: { children: ReactNode }) {
  const isPresent = useIsPresent();
  const location = useContext(UNSAFE_LocationContext);
  const route = useContext(UNSAFE_RouteContext);
  const [snapshot, setSnapshot] = useState({ location, route });
  if (isPresent && (snapshot.location !== location || snapshot.route !== route)) {
    setSnapshot({ location, route });
  }
  const shown = isPresent ? { location, route } : snapshot;
  return (
    <UNSAFE_LocationContext.Provider value={shown.location}>
      <UNSAFE_RouteContext.Provider value={shown.route}>{children}</UNSAFE_RouteContext.Provider>
    </UNSAFE_LocationContext.Provider>
  );
}
