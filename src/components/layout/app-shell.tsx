'use client';

import { useEffect } from 'react';
import { usePathname, useRouter } from 'next/navigation';
import { Sidebar } from './sidebar';

const AUTH_PATHS = new Set(['/login']);

export function AppShell({ children }: { children: React.ReactNode }) {
  const pathname = usePathname() ?? '/';
  const router = useRouter();
  const isAuthPage = AUTH_PATHS.has(pathname);

  useEffect(() => {
    if (isAuthPage) return;
    let active = true;
    fetch('/api/overview')
      .then((res) => {
        if (active && res.status === 401) {
          router.replace(`/login?callbackUrl=${encodeURIComponent(pathname)}`);
        }
      })
      .catch(() => undefined);
    return () => {
      active = false;
    };
  }, [isAuthPage, pathname, router]);

  if (isAuthPage) {
    return <div className="auth-shell">{children}</div>;
  }

  return (
    <div className="app-shell">
      <Sidebar pathname={pathname} />
      <div className="main">{children}</div>
    </div>
  );
}
