import React from 'react';
import {
  Home,
  Lock,
  LockKeyhole,
  Settings,
  ShieldCheck,
  Sparkles,
} from 'lucide-react';
import { useLoxvlt, type AppRoute } from '../../store/useLoxvltStore';
import { BrandLogo } from './BrandLogo';

const SIDEBAR_ITEMS: Array<{
  route: AppRoute;
  label: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { route: 'home', label: 'Home', icon: Home },
  { route: 'vault', label: 'Vault', icon: LockKeyhole },
  { route: 'generator', label: 'Generator', icon: Sparkles },
  { route: 'security', label: 'Security', icon: ShieldCheck },
  { route: 'settings', label: 'Settings', icon: Settings },
];

export const DesktopSidebar: React.FC = () => {
  const { route, navigate, user, online, lockVault } = useLoxvlt();

  return (
    <aside
      aria-label="Desktop navigation"
      className="hidden lg:flex lg:flex-col lg:w-64 lg:shrink-0 lg:sticky lg:top-0 lg:h-screen border-r border-[var(--border-subtle)] bg-[var(--bg-nav)] backdrop-blur-xl px-4 py-6 justify-between"
    >
      <div className="space-y-6">
        <div className="px-2">
          <BrandLogo variant="long" className="h-8 object-contain object-left" />
          <div className="mt-2.5 flex items-center gap-1.5 text-[11px] text-[var(--text-muted)]">
            <span
              className={`w-2 h-2 rounded-full ${online ? 'bg-emerald-400 lox-live-dot' : 'bg-amber-400'}`}
            />
            <span>Zero-Knowledge · {online ? 'Synced' : 'Offline'}</span>
          </div>
        </div>

        <nav className="space-y-1">
          {SIDEBAR_ITEMS.map(({ route: itemRoute, label, icon: Icon }) => {
            const active = route === itemRoute || (itemRoute === 'settings' && route === 'about');
            return (
              <button
                key={itemRoute}
                type="button"
                onClick={() => navigate(itemRoute)}
                className={`group w-full flex items-center gap-3 px-3.5 py-2.5 rounded-xl text-sm font-semibold cursor-pointer transition-all duration-150 ${
                  active
                    ? 'bg-cyan-500/15 text-cyan-300 border border-cyan-400/35 translate-x-0.5'
                    : 'text-[var(--text-secondary)] border border-transparent hover:bg-[var(--bg-card-hover)] hover:text-[var(--text-primary)] hover:translate-x-0.5'
                }`}
              >
                <Icon
                  className={`w-4 h-4 shrink-0 transition-transform duration-150 ${
                    active ? 'scale-110' : 'group-hover:scale-105'
                  }`}
                />
                <span>{label}</span>
              </button>
            );
          })}
        </nav>
      </div>

      <div className="space-y-2.5 pt-4 border-t border-[var(--border-subtle)]">
        <div className="px-2 min-w-0">
          <div className="text-xs font-semibold truncate">
            {(user?.user_metadata?.display_name as string) || 'LOXVLT User'}
          </div>
          <div className="text-[11px] text-[var(--text-muted)] truncate">{user?.email}</div>
        </div>
        <button
          type="button"
          onClick={lockVault}
          className="lox-btn-ghost w-full text-xs py-2.5"
        >
          <Lock className="w-3.5 h-3.5" />
          Lock Vault
        </button>
      </div>
    </aside>
  );
};
