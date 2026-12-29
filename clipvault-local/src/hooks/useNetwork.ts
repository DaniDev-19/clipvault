import { useCallback, useEffect, useRef, useState } from "react";
import { listen } from "@tauri-apps/api/event";
import { networkApi } from "../api/network";
import type {
  HostAudit,
  LocalNetworkInfo,
  NetworkScan,
  NetworkScanSummary,
  ScanProgress,
  ScanRequest,
} from "../types/network";

export function useNetwork() {
  const [localInfo, setLocalInfo] = useState<LocalNetworkInfo | null>(null);
  const [infoLoading, setInfoLoading] = useState(true);
  const [infoError, setInfoError] = useState<string | null>(null);
  const [history, setHistory] = useState<NetworkScanSummary[]>([]);
  const [historyError, setHistoryError] = useState<string | null>(null);
  const [scan, setScan] = useState<NetworkScan | null>(null);
  const [scanning, setScanning] = useState(false);
  const [progress, setProgress] = useState<ScanProgress | null>(null);
  const [scanError, setScanError] = useState<string | null>(null);
  const [loadingScan, setLoadingScan] = useState(false);
  const activeScanId = useRef<string | null>(null);
  const scanningRef = useRef(false);

  const refreshInfo = useCallback(async () => {
    setInfoLoading(true);
    setInfoError(null);
    try {
      setLocalInfo(await networkApi.localInfo());
    } catch (reason) {
      setInfoError(String(reason));
    } finally {
      setInfoLoading(false);
    }
  }, []);

  const refreshHistory = useCallback(async () => {
    try {
      setHistory(await networkApi.list());
      setHistoryError(null);
    } catch (reason) {
      setHistoryError(String(reason));
    }
  }, []);

  useEffect(() => {
    void refreshInfo();
    void refreshHistory();
  }, [refreshInfo, refreshHistory]);

  useEffect(() => {
    let disposed = false;
    let unlisten: (() => void) | null = null;
    void listen<ScanProgress>("network-scan-progress", (event) => {
      if (disposed || !scanningRef.current) return;
      if (event.payload.scanId) activeScanId.current = event.payload.scanId;
      setProgress(event.payload);
    })
      .then((stop) => {
        if (disposed) stop();
        else unlisten = stop;
      })
      .catch(() => {
        // Fuera del entorno Tauri no hay canal de eventos; el escaneo no está disponible igualmente.
      });
    return () => {
      disposed = true;
      unlisten?.();
    };
  }, []);

  const startScan = useCallback(
    async (request: ScanRequest): Promise<NetworkScan | null> => {
      setScanning(true);
      scanningRef.current = true;
      setScanError(null);
      activeScanId.current = null;
      setProgress({
        scanId: "",
        phase: "starting",
        message: "Iniciando escaneo de la red local...",
        percent: 0,
        hostsFound: 0,
      });
      try {
        const result = await networkApi.start(request);
        setScan(result);
        await refreshHistory();
        return result;
      } catch (reason) {
        setScanError(String(reason));
        return null;
      } finally {
        scanningRef.current = false;
        setScanning(false);
        setProgress(null);
        activeScanId.current = null;
      }
    },
    [refreshHistory],
  );

  const cancelScan = useCallback(async () => {
    try {
      await networkApi.cancel(activeScanId.current);
    } catch (reason) {
      setScanError(String(reason));
    }
  }, []);

  const loadScan = useCallback(async (id: string) => {
    setLoadingScan(true);
    setScanError(null);
    try {
      setScan(await networkApi.get(id));
    } catch (reason) {
      setScanError(String(reason));
    } finally {
      setLoadingScan(false);
    }
  }, []);

  const deleteScan = useCallback(
    async (id: string) => {
      try {
        await networkApi.remove(id);
        setScan((current) => (current?.id === id ? null : current));
        await refreshHistory();
      } catch (reason) {
        setScanError(String(reason));
      }
    },
    [refreshHistory],
  );

  const applyHostAudit = useCallback(
    (scanId: string, hostIp: string, audit: HostAudit) => {
      setScan((current) => {
        if (!current || current.id !== scanId) return current;
        return {
          ...current,
          hosts: current.hosts.map((host) =>
            host.ip === hostIp ? { ...host, audit } : host,
          ),
        };
      });
    },
    [],
  );

  return {
    localInfo,
    infoLoading,
    infoError,
    refreshInfo,
    history,
    historyError,
    refreshHistory,
    scan,
    scanning,
    progress,
    scanError,
    loadingScan,
    startScan,
    cancelScan,
    loadScan,
    deleteScan,
    applyHostAudit,
  };
}
