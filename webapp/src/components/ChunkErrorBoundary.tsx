import { Component, type ComponentChildren } from 'preact';
import { t } from '@/lib/i18n';

interface ChunkErrorBoundaryState {
  failed: boolean;
}

/**
 * deep31440: a failed lazy-route chunk (stale tab after a deploy, a
 * dropped connection mid-navigation) used to white-screen the whole
 * app. Catch it per route and offer a reload, which fetches the
 * current shell/chunks; the raw error is never shown.
 */
export default class ChunkErrorBoundary extends Component<
  { children: ComponentChildren },
  ChunkErrorBoundaryState
> {
  state: ChunkErrorBoundaryState = { failed: false };

  static getDerivedStateFromError(): ChunkErrorBoundaryState {
    return { failed: true };
  }

  componentDidCatch(): void {
    // Intentionally silent: no error details in the UI or logs.
  }

  render() {
    if (!this.state.failed) return this.props.children;
    return (
      <div className="card" role="alert" style={{ padding: '24px', display: 'grid', gap: '12px' }}>
        <p style={{ margin: 0 }}>{t('txt_chunk_load_failed')}</p>
        <div>
          <button
            type="button"
            className="btn btn-primary"
            onClick={() => window.location.reload()}
          >
            {t('txt_refresh')}
          </button>
        </div>
      </div>
    );
  }
}
