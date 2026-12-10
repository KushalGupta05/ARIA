import { useCallback, useEffect, useRef, useState } from 'react';
import { fetchAlerts } from '../api/ariaClient.js';

const POLL_MS = Number(import.meta.env.VITE_POLL_MS) || 5000;

// Polls the ARIA API and exposes live alert state to pages.
export function useLiveAlerts() {
  const [alerts, setAlerts] = useState([]);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState(null);
  const [lastUpdated, setLastUpdated] = useState(null);
  const alive = useRef(true);
  const sequence = useRef(0);

  const refresh = useCallback(async (fresh = false) => {
    const current = ++sequence.current;
    try {
      const data = await fetchAlerts(fresh === true);
      if (!alive.current || current !== sequence.current) return;
      setAlerts(data);
      setError(null);
      setLastUpdated(new Date());
    } catch (e) {
      if (alive.current && current === sequence.current) setError(e.message || String(e));
    } finally {
      if (alive.current && current === sequence.current) setLoading(false);
    }
  }, []);

  useEffect(() => {
    alive.current = true;
    refresh();
    const id = setInterval(refresh, POLL_MS);
    return () => { alive.current = false; clearInterval(id); };
  }, [refresh]);

  return { alerts, loading, error, lastUpdated, refresh, setAlerts };
}
