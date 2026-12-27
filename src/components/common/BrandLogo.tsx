import React from 'react';
import { useLoxvlt } from '../../store/useLoxvltStore';
import markLogo from '../../assets/loxvlt-mark.png';
import darkWordmark from '../../assets/loxvlt-logo-dark.png';
import lightWordmark from '../../assets/loxvlt-logo-light.png';

interface BrandLogoProps {
  variant?: 'mark' | 'long';
  className?: string;
}

export const BrandLogo: React.FC<BrandLogoProps> = ({ variant = 'mark', className = 'h-9' }) => {
  const { preferences } = useLoxvlt();
  if (variant === 'long') {
    const src = preferences.theme === 'dark' ? darkWordmark : lightWordmark;
    return <img src={src} alt="LOXVLT" className={`${className} w-auto object-contain select-none`} />;
  }
  return (
    <img
      src={markLogo}
      alt="LOXVLT"
      className={`${className} w-auto object-contain select-none`}
    />
  );
};
