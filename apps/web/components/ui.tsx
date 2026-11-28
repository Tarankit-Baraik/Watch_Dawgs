"use client";

import { useCallback, useEffect, useState } from "react";
import { ACTOR_KEY, api, getActor } from "@/lib/api";

export function BandBadge({ band }: { band: string }) {
  return <span className={`band band-${band}`}>{band}</span>;
}

export function ErrorBox({ error }: { error: string | null }) {
  return error ? (
    <p className="error" role="alert">
      {error}
    </p>
  ) : null;
}

/** GET a JSON resource; `path` null means "not yet". */
export function useLoad<T>(path: string | null) {
  const [data, setData] = useState<T | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [loading, setLoading] = useState(false);
  const reload = useCallback(async () => {
    if (!path) return;
    setLoading(true);
    try {
      setData(await api<T>(path));
      setError(null);
    } catch (e) {
      setError((e as Error).message);
    } finally {
      setLoading(false);
    }
  }, [path]);
  useEffect(() => {
    reload();
  }, [reload]);
  return { data, error, loading, reload };
}

export function ActorPicker() {
  const [actor, setActor] = useState("");
  useEffect(() => setActor(getActor()), []);
  return (
    <label className="actor" title="Demo identity sent as X-Actor. Not authentication.">
      Acting as{" "}
      <input
        list="demo-users"
        value={actor}
        placeholder="username"
        onChange={(e) => {
          setActor(e.target.value);
          try {
            localStorage.setItem(ACTOR_KEY, e.target.value.trim());
          } catch {
            /* private mode: header falls back to empty */
          }
        }}
      />
      <datalist id="demo-users">
        <option value="analyst1" />
        <option value="approver1" />
      </datalist>
    </label>
  );
}
