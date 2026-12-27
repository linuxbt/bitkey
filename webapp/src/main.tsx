import { render } from 'preact';
import { QueryClient, QueryClientProvider } from '@tanstack/react-query';
import App from './App';
import { initI18n } from './lib/i18n';
import { registerNodeWardenServiceWorker } from './lib/pwa';
import './tailwind.css';

const queryClient = new QueryClient({
  defaultOptions: {
    queries: {
      retry: 1,
      refetchOnWindowFocus: false,
      staleTime: 30_000,
    },
  },
});

const root = document.getElementById('root')!;
root.setAttribute('translate', 'no');
// deep125040 E1: spellcheck inherits from the root, so no field in
// the vault (secrets included) is sent to the browser's spellcheck
// service unless a field explicitly opts back in (none does).
root.setAttribute('spellcheck', 'false');

function renderApp(): void {
  render(
    <QueryClientProvider client={queryClient}>
      <App />
    </QueryClientProvider>,
    root
  );
}

void initI18n().finally(() => {
  renderApp();
  registerNodeWardenServiceWorker();
});
