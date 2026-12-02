import type { Metadata } from 'next';
import './globals.css';
import { AppShell } from '../components/layout/app-shell';

export const metadata: Metadata = {
  title: 'AI Forge',
  description: 'Camada de entrega, confiança e evidência para agentes de IA empresariais.',
};

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html lang="pt">
      <body>
        <AppShell>{children}</AppShell>
      </body>
    </html>
  );
}
