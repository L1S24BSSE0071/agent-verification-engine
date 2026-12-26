import { useCallback, useEffect, useMemo, useRef, useState } from 'react';

// Small data-fetching hook: runs `loader(signal)`, exposes
// {data, error, loading, reload}. Reloads when deps change.
//
// Stale-data rules:
// - When deps change (e.g. navigating claim A -> claim B) the previous
//   data is cleared immediately, so the old record never renders under
//   the new URL while the fetch is in flight.
// - A same-deps reload (polling, Refresh) keeps the current data; a
//   transient failure sets `error` but keeps `data`, so pages show a
//   banner over the existing content (and open modals) instead of
//   blanking. `reload()` resolves true/false for polling backoff.
export function useAsync(loader, deps = []) {
  const [state, setState] = useState({ data: null, error: null, loading: true });
  const loaderRef = useRef(loader);
  loaderRef.current = loader;
  const depsKey = JSON.stringify(deps);
  const lastDepsKey = useRef(depsKey);
  // Sequence + abort guard: starting a run aborts and supersedes the
  // previous one, and only the latest run may write state. Without
  // this, overlapping reloads (poll tick vs manual Refresh vs a deps
  // change) race — whichever response lands last wins, even if it is
  // the stale one. The sequence check also covers loaders that ignore
  // the abort signal.
  const seqRef = useRef(0);
  const controllerRef = useRef(null);

  const run = useCallback((clearFirst) => {
    const seq = ++seqRef.current;
    controllerRef.current?.abort();
    const controller = new AbortController();
    controllerRef.current = controller;
    if (clearFirst) setState({ data: null, error: null, loading: true });
    else setState((s) => ({ ...s, loading: true }));
    const isCurrent = () => seq === seqRef.current && !controller.signal.aborted;
    return loaderRef.current(controller.signal)
      .then((data) => {
        if (isCurrent()) setState({ data, error: null, loading: false });
        return true;
      })
      .catch((error) => {
        // Superseded/aborted runs resolve true: the fresher run owns
        // the state (and the polling backoff decision), not this one.
        if (!isCurrent() || error.name === 'AbortError') return true;
        setState((s) => ({ data: s.data, error, loading: false }));
        return false;
      });
  }, []);

  useEffect(() => {
    const depsChanged = lastDepsKey.current !== depsKey;
    lastDepsKey.current = depsKey;
    run(depsChanged);
    return () => {
      seqRef.current += 1;
      controllerRef.current?.abort();
    };
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [depsKey, run]);

  const reload = useCallback(() => run(false), [run]);

  const setData = useCallback((data) => {
    // A caller-supplied value supersedes any in-flight fetch, which
    // must not land afterwards and overwrite it.
    seqRef.current += 1;
    controllerRef.current?.abort();
    setState({ data, error: null, loading: false });
  }, []);

  return { ...state, reload, setData };
}

// Poll `fn` while `active` is true. Never overlaps: the next run is
// scheduled only after the previous one settles. Failures (fn resolving
// false or rejecting) back off exponentially up to 30s; a success
// resets the delay. Used to follow queued/running verifications.
export function usePolling(active, fn, intervalMs = 2500) {
  const fnRef = useRef(fn);
  fnRef.current = fn;
  useEffect(() => {
    if (!active) return undefined;
    let cancelled = false;
    let timer = null;
    let delay = intervalMs;
    const tick = async () => {
      let ok = true;
      try {
        ok = (await fnRef.current()) !== false;
      } catch {
        ok = false;
      }
      if (cancelled) return;
      delay = ok ? intervalMs : Math.min(delay * 2, 30000);
      timer = setTimeout(tick, delay);
    };
    timer = setTimeout(tick, intervalMs);
    return () => {
      cancelled = true;
      clearTimeout(timer);
    };
  }, [active, intervalMs]);
}

// Track browser online/offline state for the offline banner.
export function useOnline() {
  const [online, setOnline] = useState(
    () => (typeof navigator === 'undefined' ? true : navigator.onLine),
  );
  useEffect(() => {
    const goOnline = () => setOnline(true);
    const goOffline = () => setOnline(false);
    window.addEventListener('online', goOnline);
    window.addEventListener('offline', goOffline);
    return () => {
      window.removeEventListener('online', goOnline);
      window.removeEventListener('offline', goOffline);
    };
  }, []);
  return online;
}

// Client-side search / sort / pagination over an already-fetched list
// (the fetch itself asks the server for up to 1000 rows and pages label
// that bound). `sorters` maps a sort key to a comparator;
// `getSearchText(item)` returns the haystack for the search box (omit
// to disable built-in search). Filtering/sorting is memoised so typing
// elsewhere on the page does not re-sort a 1000-row list every render.
export function usePagedList(items, { sorters = {}, defaultSort = '', getSearchText = null, pageSize: initialPageSize = 10 } = {}) {
  const [query, setQueryRaw] = useState('');
  const [sort, setSortRaw] = useState(defaultSort);
  const [page, setPage] = useState(1);
  const [pageSize, setPageSizeRaw] = useState(initialPageSize);

  const setQuery = useCallback((value) => { setQueryRaw(value); setPage(1); }, []);
  const setSort = useCallback((value) => { setSortRaw(value); setPage(1); }, []);
  const setPageSize = useCallback((value) => { setPageSizeRaw(value); setPage(1); }, []);

  const getSearchTextRef = useRef(getSearchText);
  getSearchTextRef.current = getSearchText;
  const sortersRef = useRef(sorters);
  sortersRef.current = sorters;
  const hasSearch = Boolean(getSearchText);

  const { total, pageCount, safePage, paged, filtered } = useMemo(() => {
    const list = (Array.isArray(items) ? items : [])
      .filter((item) => item && typeof item === 'object');
    const needle = query.trim().toLowerCase();
    const matched = needle && hasSearch
      ? list.filter((item) => String(getSearchTextRef.current(item) || '').toLowerCase().includes(needle))
      : list;
    const comparator = sort && sortersRef.current[sort];
    const sorted = comparator ? [...matched].sort(comparator) : matched;
    const totalCount = sorted.length;
    const effectivePageSize = pageSize === 'all' ? Math.max(totalCount, 1) : pageSize;
    const pages = Math.max(1, Math.ceil(totalCount / effectivePageSize));
    const current = Math.min(page, pages);
    return {
      total: totalCount,
      pageCount: pages,
      safePage: current,
      paged: sorted.slice((current - 1) * effectivePageSize, current * effectivePageSize),
      filtered: sorted,
    };
  }, [items, query, sort, page, pageSize, hasSearch]);

  return {
    query, setQuery, sort, setSort,
    page: safePage, setPage, pageSize, setPageSize,
    total, pageCount, paged, filtered,
  };
}
