import React from 'react';

interface Alert {
    id: string;
    source_ip?: string;
    destination_ip?: string;
    event_type: string;
    severity: string;
    risk_score: number;
    summary?: string;
    mitre_technique?: string;
    process_name?: string;
    pid?: number;
    status?: string;
    url?: string;
    title?: string;
}

interface ThreatFeedProps {
    alerts: Alert[];
    onAction: (ip: string) => void;
}

const ThreatFeed: React.FC<ThreatFeedProps> = ({ alerts, onAction }) => {
    return (
        <ul style={{ listStyle: 'none', padding: 0, fontFamily: 'monospace' }}>
            {alerts.slice(0, 50).map((alert) => (
                <li key={alert.id} style={{
                    borderBottom: '1px solid var(--border-color)',
                    padding: '8px 0',
                    display: 'flex',
                    flexDirection: 'column',
                    gap: '4px',
                    opacity: 0.9
                }}>
                    <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center' }}>
                        <span style={{
                            color: 'var(--text-secondary)', fontSize: '0.85em'
                        }}>
                            [{alert.id.split('-')[1] || 'LOG'}]
                        </span>
                        <span style={{
                            color: alert.risk_score > 70 ? 'var(--danger-color)' :
                                alert.event_type === 'Browser Navigation' ? 'var(--info-color)' : 'var(--success-color)',
                            fontWeight: 'bold',
                            fontSize: '0.85em'
                        }}>
                            {alert.risk_score > 70 ? 'CRITICAL' : 'INFO'}
                        </span>
                    </div>

                    <div style={{ display: 'flex', alignItems: 'center', gap: '8px' }}>
                        <strong style={{ color: 'var(--text-primary)', fontSize: '0.9em' }}>{alert.event_type}</strong>
                        {alert.process_name && (
                            <span style={{
                                fontSize: '0.75em',
                                border: '1px solid var(--text-dim)',
                                padding: '0 4px',
                                borderRadius: '2px',
                                color: 'var(--accent-green)'
                            }}>
                                {alert.process_name}
                            </span>
                        )}
                    </div>

                    {alert.title && alert.url ? (
                        <div style={{ paddingLeft: '10px', borderLeft: '2px solid var(--info-color)' }}>
                            <div style={{ color: 'var(--text-primary)', fontWeight: 'bold' }}>{alert.title}</div>
                            <a href={alert.url} target="_blank" rel="noopener noreferrer" style={{ fontSize: '0.8em', color: 'var(--text-dim)', textDecoration: 'none', display: 'block', overflow: 'hidden', textOverflow: 'ellipsis', whiteSpace: 'nowrap' }}>
                                {alert.url}
                            </a>
                        </div>
                    ) : (
                        <div style={{ fontSize: '0.85em', color: 'var(--text-dim)', display: 'flex', alignItems: 'center', gap: '5px' }}>
                            <span style={{ color: 'var(--text-primary)' }}>{alert.source_ip || 'Internal'}</span>
                            {'>'}
                            <span style={{ color: 'var(--text-primary)' }}>{alert.destination_ip}</span>
                        </div>
                    )}

                    {alert.summary && (
                        <div style={{ fontSize: '0.75em', color: 'var(--warning-color)' }}>
                            ! {alert.summary}
                        </div>
                    )}
                </li>
            ))}
        </ul>
    );
};

export default ThreatFeed;
