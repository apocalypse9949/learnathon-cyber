import React, { useEffect, useState } from 'react';
import axios from 'axios';
import ThreatGraph from './ThreatGraph';
import ThreatFeed from './ThreatFeed';
import type { Node, Edge } from 'reactflow';

interface DashboardState {
    nodes: Node[];
    edges: Edge[];
    alerts: any[];
    incidents: any[];
    summary: string;
    totalAlerts: number;
    highRiskCount: number;
    error: string | null;
}

const API_URL = import.meta.env.VITE_API_URL || 'http://localhost:8000/api';

const Dashboard: React.FC = () => {
    const [data, setData] = useState<DashboardState>({
        nodes: [],
        edges: [],
        alerts: [],
        incidents: [],
        summary: '',
        totalAlerts: 0,
        highRiskCount: 0,
        error: null
    });

    const [toast, setToast] = useState<{ message: string, type: 'success' | 'error' } | null>(null);

    useEffect(() => {
        const fetchData = async () => {
            try {
                const [threatsRes, graphRes] = await Promise.all([
                    axios.get(`${API_URL}/threats`),
                    axios.get(`${API_URL}/graph`)
                ]);

                setData({
                    nodes: graphRes.data.nodes,
                    edges: graphRes.data.edges,
                    alerts: threatsRes.data.alerts,
                    incidents: threatsRes.data.incidents || [],
                    summary: threatsRes.data.summary,
                    totalAlerts: threatsRes.data.total_alerts,
                    highRiskCount: threatsRes.data.high_risk_count,
                    error: null
                });
            } catch (error) {
                console.error("Error fetching data:", error);
                // Do not show error on UI immediately to avoid flickering on reload
            }
        };

        fetchData();
        const interval = setInterval(fetchData, 5000); // Polling faster for "Live" feel
        return () => clearInterval(interval);
    }, []);

    const handleBlockIp = async (ip: string) => {
        try {
            await axios.post(`${API_URL}/response/block-ip/${ip}`);
            setToast({ message: `COMMAND SENT: BLOCK IP ${ip}`, type: 'success' });
            setTimeout(() => setToast(null), 3000);
        } catch (error) {
            setToast({ message: `COMMAND FAILED: ${ip}`, type: 'error' });
            setTimeout(() => setToast(null), 3000);
        }
    };

    const handleSimulateAttack = async () => {
        try {
            const res = await axios.post(`${API_URL}/simulate-attack`);
            setToast({ message: `INJECTED ${res.data.alerts_injected} ATTACK EVENTS`, type: 'success' });
            setTimeout(() => setToast(null), 4000);
        } catch (error) {
            setToast({ message: 'SIMULATION FAILED', type: 'error' });
            setTimeout(() => setToast(null), 3000);
        }
    };

    return (
        <div style={{
            height: '100vh',
            width: '100%',
            maxWidth: '100vw',
            boxSizing: 'border-box',
            display: 'flex',
            flexDirection: 'column',
            padding: '10px',
            gap: '10px',
            overflow: 'hidden'
        }}>
            {/* Header */}
            <header style={{
                display: 'flex',
                justifyContent: 'space-between',
                alignItems: 'center',
                padding: '0 20px',
                borderBottom: '1px solid var(--border-glow)'
            }}>
                <div style={{ display: 'flex', alignItems: 'center', gap: '15px' }}>
                    <h1 style={{ fontSize: '1.5em', margin: '15px 0', textShadow: '0 0 10px var(--accent-cyan)' }}>
                        SIEM<span style={{ color: 'var(--accent-cyan)' }}>FUSION</span>
                    </h1>
                    <span style={{
                        fontSize: '0.8em',
                        color: 'var(--success-color)',
                        border: '1px solid var(--success-color)',
                        padding: '2px 8px',
                        borderRadius: '4px'
                    }}>
                        ONLINE
                    </span>
                </div>
                <div style={{ fontSize: '0.9em', color: 'var(--text-secondary)', display: 'flex', alignItems: 'center', gap: '15px' }}>
                    <button
                        onClick={handleSimulateAttack}
                        style={{
                            border: '1px solid var(--accent-pink)',
                            background: 'rgba(255, 0, 85, 0.1)',
                            color: 'var(--accent-pink)',
                            padding: '6px 16px',
                            fontSize: '0.8em',
                            letterSpacing: '1px',
                            cursor: 'pointer',
                            transition: 'all 0.2s ease',
                        }}
                    >
                        SIMULATE ATTACK
                    </button>
                    Make it <span style={{ color: 'var(--accent-pink)' }}>SAFE</span>
                </div>
            </header>

            {/* Main Grid */}
            <div className="dashboard-grid">

                {/* Column 1: Intel & Incidents */}
                <div style={{ display: 'flex', flexDirection: 'column', gap: '10px', minWidth: 0 }}>
                    {/* Stats Module */}
                    <div className="glass-panel" style={{ padding: '15px', flexShrink: 0 }}>
                        <h3 style={{ marginTop: 0, fontSize: '1em', color: 'var(--text-secondary)' }}>SYSTEM STATUS</h3>
                        <div style={{ display: 'grid', gridTemplateColumns: '1fr 1fr', gap: '10px', marginTop: '10px' }}>
                            <div style={{ textAlign: 'center', padding: '10px', background: 'rgba(0,0,0,0.3)', borderRadius: '4px' }}>
                                <div style={{ fontSize: '1.5em', fontWeight: 'bold' }}>{data.totalAlerts}</div>
                                <div style={{ fontSize: '0.7em', color: 'var(--text-secondary)' }}>EVENTS</div>
                            </div>
                            <div style={{ textAlign: 'center', padding: '10px', background: 'rgba(255, 0, 85, 0.1)', borderRadius: '4px', border: '1px solid var(--danger-color)' }}>
                                <div style={{ fontSize: '1.5em', fontWeight: 'bold', color: 'var(--danger-color)' }}>{data.highRiskCount}</div>
                                <div style={{ fontSize: '0.7em', color: 'var(--danger-color)' }}>CRITICAL</div>
                            </div>
                        </div>
                    </div>

                    {/* AI Summary */}
                    <div className="glass-panel" style={{ padding: '15px', flexShrink: 0, maxHeight: '200px', overflowY: 'auto' }}>
                        <h3 style={{ marginTop: 0, fontSize: '1em', color: 'var(--accent-cyan)' }}>AI INTEL</h3>
                        <div style={{ fontSize: '0.85em', color: 'var(--text-primary)', lineHeight: 1.4, fontFamily: 'monospace' }}>
                            &gt; ANALYZING PATTERNS...<br />
                            {data.summary ? `> ${data.summary}` : "> NO DATA"}
                        </div>
                    </div>

                    {/* Incidents List */}
                    <div className="glass-panel" style={{ padding: '15px', flexGrow: 1, overflowY: 'auto' }}>
                        <h3 style={{ marginTop: 0, fontSize: '1em', color: 'var(--danger-color)' }}>ACTIVE INCIDENTS</h3>
                        {data.incidents.length === 0 ? (
                            <div style={{ textAlign: 'center', padding: '20px', color: 'var(--text-dim)' }}>
                                NO INCIDENTS
                            </div>
                        ) : (
                            <ul style={{ listStyle: 'none', padding: 0 }}>
                                {data.incidents.map((inc: any) => (
                                    <li key={inc.id} style={{
                                        marginBottom: '10px',
                                        padding: '10px',
                                        border: '1px solid var(--danger-color)',
                                        background: 'rgba(255, 0, 85, 0.05)',
                                        position: 'relative'
                                    }}>
                                        <div style={{ fontWeight: 'bold', color: 'var(--text-primary)' }}>{inc.title}</div>
                                        <div style={{ fontSize: '0.8em', color: 'var(--text-secondary)', margin: '5px 0' }}>
                                            MITRE: {inc.mitre_chain.join(', ')}
                                        </div>
                                        <button
                                            onClick={() => handleBlockIp(inc.id.replace('inc-', '').replace(/-/g, '.'))}
                                            style={{ width: '100%', fontSize: '0.75em' }}>
                                            INITIATE CONTAINMENT
                                        </button>
                                    </li>
                                ))}
                            </ul>
                        )}
                    </div>
                </div>

                {/* Column 2: Threat Map (Central) */}
                <div className="glass-panel" style={{ padding: '0', position: 'relative', display: 'flex', flexDirection: 'column', minWidth: 0 }}>
                    <div style={{
                        position: 'absolute', top: '10px', left: '10px', zIndex: 10,
                        background: 'black', padding: '5px 10px', border: '1px solid var(--accent-cyan)', fontSize: '0.8em'
                    }}>
                        LIVE ATTACK MAP // GLOBAL VIEW
                    </div>
                    <div style={{ flexGrow: 1 }}>
                        <ThreatGraph nodes={data.nodes} edges={data.edges} />
                    </div>
                </div>

                {/* Column 3: Live Feed */}
                <div className="glass-panel" style={{ padding: '0', display: 'flex', flexDirection: 'column', minWidth: 0 }}>
                    <div style={{ padding: '15px', borderBottom: '1px solid var(--border-color)' }}>
                        <h3 style={{ margin: 0, fontSize: '1em', color: 'var(--accent-green)' }}>NETWORK TELEMETRY</h3>
                    </div>
                    <div style={{ flexGrow: 1, overflowY: 'auto', padding: '10px' }}>
                        <ThreatFeed alerts={data.alerts} onAction={handleBlockIp} />
                    </div>
                </div>

            </div>

            {/* Toast Notification */}
            {toast && (
                <div style={{
                    position: 'fixed', bottom: '30px', left: '50%', transform: 'translateX(-50%)',
                    background: toast.type === 'success' ? 'var(--bg-secondary)' : 'var(--bg-secondary)',
                    border: `1px solid ${toast.type === 'success' ? 'var(--success-color)' : 'var(--danger-color)'}`,
                    color: 'var(--text-primary)', padding: '15px 30px', borderRadius: '4px', zIndex: 2000,
                    boxShadow: `0 0 20px ${toast.type === 'success' ? 'var(--success-color)' : 'var(--danger-color)'}`,
                    fontFamily: 'monospace', fontSize: '1.2em'
                }}>
                    [{toast.type.toUpperCase()}] {toast.message}
                </div>
            )}
        </div>
    );
};

export default Dashboard;
