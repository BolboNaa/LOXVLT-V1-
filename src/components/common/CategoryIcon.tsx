import React from 'react';
import {
  Briefcase,
  Cloud,
  CreditCard,
  Folder,
  Globe,
  KeyRound,
  Landmark,
  Mail,
  Shield,
  ShoppingBag,
  Smartphone,
  Tv,
  Users,
  Wallet,
} from 'lucide-react';

export const CATEGORY_ICON_OPTIONS = [
  { key: 'users', label: 'Social' },
  { key: 'landmark', label: 'Banking' },
  { key: 'briefcase', label: 'Work' },
  { key: 'shopping-bag', label: 'Shopping' },
  { key: 'mail', label: 'Email' },
  { key: 'tv', label: 'Media' },
  { key: 'shield', label: 'Identity' },
  { key: 'credit-card', label: 'Cards' },
  { key: 'cloud', label: 'Cloud' },
  { key: 'globe', label: 'Web' },
  { key: 'smartphone', label: 'Apps' },
  { key: 'wallet', label: 'Wallet' },
  { key: 'key', label: 'Keys' },
  { key: 'folder', label: 'Other' },
] as const;

export const CategoryIcon: React.FC<{ icon: string; className?: string }> = ({
  icon,
  className = 'w-4 h-4',
}) => {
  switch (icon) {
    case 'users':
      return <Users className={className} />;
    case 'landmark':
      return <Landmark className={className} />;
    case 'briefcase':
      return <Briefcase className={className} />;
    case 'shopping-bag':
      return <ShoppingBag className={className} />;
    case 'mail':
      return <Mail className={className} />;
    case 'tv':
      return <Tv className={className} />;
    case 'shield':
      return <Shield className={className} />;
    case 'credit-card':
      return <CreditCard className={className} />;
    case 'cloud':
      return <Cloud className={className} />;
    case 'globe':
      return <Globe className={className} />;
    case 'smartphone':
      return <Smartphone className={className} />;
    case 'wallet':
      return <Wallet className={className} />;
    case 'key':
      return <KeyRound className={className} />;
    default:
      return <Folder className={className} />;
  }
};

export function serviceMonogramColor(name: string): string {
  const palette = [
    'from-cyan-500/25 to-blue-600/35 text-cyan-300 border-cyan-500/30',
    'from-violet-500/25 to-indigo-600/35 text-violet-300 border-violet-500/30',
    'from-emerald-500/25 to-teal-600/35 text-emerald-300 border-emerald-500/30',
    'from-sky-500/25 to-cyan-600/35 text-sky-300 border-sky-500/30',
    'from-amber-500/25 to-orange-600/35 text-amber-300 border-amber-500/30',
    'from-pink-500/25 to-rose-600/35 text-pink-300 border-pink-500/30',
  ];
  let hash = 0;
  for (let i = 0; i < name.length; i++) hash = (hash * 31 + name.charCodeAt(i)) >>> 0;
  return palette[hash % palette.length];
}
