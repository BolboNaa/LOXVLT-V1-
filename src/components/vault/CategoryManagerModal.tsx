import React, { useState } from 'react';
import { Pencil, Plus, Trash2 } from 'lucide-react';
import type { CategoryRecord } from '../../security';
import { useLoxvlt } from '../../store/useLoxvltStore';
import { SheetModal } from '../common/UiPrimitives';
import { CATEGORY_ICON_OPTIONS, CategoryIcon } from '../common/CategoryIcon';

export const CategoryManagerModal: React.FC<{ open: boolean; onClose: () => void }> = ({
  open,
  onClose,
}) => {
  const { categories, credentials, saveCategory, deleteCustomCategory } = useLoxvlt();
  const [editing, setEditing] = useState<CategoryRecord | null>(null);
  const [name, setName] = useState('');
  const [icon, setIcon] = useState('folder');
  const [busy, setBusy] = useState(false);

  const resetForm = () => {
    setEditing(null);
    setName('');
    setIcon('folder');
  };

  const handleSave = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!name.trim()) return;
    setBusy(true);
    try {
      await saveCategory(editing, name, icon);
      resetForm();
    } finally {
      setBusy(false);
    }
  };

  const countInCategory = (catId: string) =>
    credentials.filter((c) => c.data.categoryId === catId).length;

  return (
    <SheetModal
      open={open}
      onClose={() => {
        resetForm();
        onClose();
      }}
      title="Manage Categories"
      subtitle="Category names & icons are encrypted before cloud sync"
    >
      <div className="space-y-4">
        <form onSubmit={handleSave} className="lox-card p-3.5 space-y-3">
          <div className="text-xs font-semibold text-cyan-400">
            {editing ? `Edit "${editing.data.name}"` : 'Create Custom Category'}
          </div>
          <input
            className="lox-input"
            placeholder="Category name (e.g. Travel, Crypto)"
            value={name}
            onChange={(e) => setName(e.target.value)}
            maxLength={40}
          />
          <div className="grid grid-cols-7 gap-1.5">
            {CATEGORY_ICON_OPTIONS.map((opt) => (
              <button
                key={opt.key}
                type="button"
                onClick={() => setIcon(opt.key)}
                title={opt.label}
                className={`h-9 rounded-xl border flex items-center justify-center cursor-pointer transition-colors ${
                  icon === opt.key
                    ? 'border-cyan-400 bg-cyan-500/20 text-cyan-300'
                    : 'border-[var(--border-subtle)] bg-[var(--bg-input)] text-[var(--text-muted)]'
                }`}
              >
                <CategoryIcon icon={opt.key} className="w-4 h-4" />
              </button>
            ))}
          </div>
          <div className="flex gap-2">
            {editing && (
              <button type="button" onClick={resetForm} className="lox-btn-ghost flex-1 text-xs">
                Cancel
              </button>
            )}
            <button type="submit" disabled={busy || !name.trim()} className="lox-btn-primary flex-1 text-xs">
              <Plus className="w-3.5 h-3.5" />
              {editing ? 'Update Category' : 'Add Category'}
            </button>
          </div>
        </form>

        <div className="space-y-2 max-h-64 overflow-y-auto pr-0.5">
          {categories.map((cat) => (
            <div
              key={cat.id}
              className="lox-card px-3.5 py-2.5 flex items-center justify-between gap-2"
            >
              <div className="flex items-center gap-2.5 min-w-0">
                <div className="w-8 h-8 rounded-xl bg-cyan-500/12 border border-cyan-500/25 flex items-center justify-center text-cyan-300">
                  <CategoryIcon icon={cat.data.icon} className="w-4 h-4" />
                </div>
                <div className="min-w-0">
                  <div className="text-xs font-semibold truncate">{cat.data.name}</div>
                  <div className="text-[11px] text-[var(--text-muted)]">
                    {countInCategory(cat.id)} items {cat.data.isDefault ? '· Default' : '· Custom'}
                  </div>
                </div>
              </div>
              <div className="flex items-center gap-1">
                <button
                  type="button"
                  onClick={() => {
                    setEditing(cat);
                    setName(cat.data.name);
                    setIcon(cat.data.icon);
                  }}
                  aria-label="Rename category"
                  className="p-2 rounded-lg text-[var(--text-muted)] hover:text-cyan-400 cursor-pointer"
                >
                  <Pencil className="w-3.5 h-3.5" />
                </button>
                {!cat.data.isDefault && (
                  <button
                    type="button"
                    onClick={() => void deleteCustomCategory(cat)}
                    aria-label="Delete custom category"
                    className="p-2 rounded-lg text-[var(--text-muted)] hover:text-rose-400 cursor-pointer"
                  >
                    <Trash2 className="w-3.5 h-3.5" />
                  </button>
                )}
              </div>
            </div>
          ))}
        </div>
      </div>
    </SheetModal>
  );
};
