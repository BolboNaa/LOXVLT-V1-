import React from 'react';
import { Home, LockKeyhole, Settings, ShieldCheck } from 'lucide-react';
import { useLoxvlt, type AppRoute } from '../../store/useLoxvltStore';

const NAV_ITEMS: Array<{ route: AppRoute; label: string; icon: React.ComponentType<{ className?: string }> }> = [
  { route: 'home', label: 'Home', icon: Home },
  { route: 'vault', label: 'Vault', icon: LockKeyhole },
  { route: 'security', label: 'Security', icon: ShieldCheck },
  { route: 'settings', label: 'Settings', icon: Settings },
];

export const BottomNav: React.FC = () => {
  const { route, navigate } = useLoxvlt();

  return (
    <nav
      aria-label="Primary navigation"
      className="lg:hidden fixed bottom-0 left-1/2 -translate-x-1/2 z-40 w-full max-w-[480px] border-t border-[var(--border-subtle)] backdrop-blur-xl safe-bottom"
      style={{ backgroundColor: 'var(--bg-nav)' }}
    >
      <div className="grid grid-cols-4 px-2 pt-2">
        {NAV_ITEMS.map(({ route: itemRoute, label, icon: Icon }) => {
          const active = route === itemRoute || (itemRoute === 'settings' && route === 'about');
          return (
            <button
              key={itemRoute}
              type="button"
              onClick={() => navigate(itemRoute)}
              className="lox-press relative flex flex-col items-center justify-center gap-1 py-1.5 rounded-xl cursor-pointer transition-colors"
            >
              {active && (
                <span
                  className="lox-indicator-in absolute -top-2 h-[3px] w-10 rounded-full"
                  style={{ background: 'linear-gradient(90deg, #22d3ee, #a855f7)' }}
                />
              )}
              <Icon
                className={`w-5 h-5 transition-transform duration-200 ${
                  active ? 'text-cyan-400 scale-110' : 'text-[var(--text-muted)]'
                }`}
              />
              <span
                className={`text-[11px] font-medium ${
                  active ? 'text-cyan-400' : 'text-[var(--text-muted)]'
                }`}
              >
                {label}
              </span>
            </button>
          );
        })}
      </div>
    </nav>
  );
};
