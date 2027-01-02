// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
import { useRef } from 'react';
import { useTranslation } from 'react-i18next';
import { ArrowLeftRight, Camera, ExternalLink, Info, Maximize2, MoreVertical, Rewind, X } from 'lucide-react';
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuSub,
  DropdownMenuSubContent,
  DropdownMenuSubTrigger,
  DropdownMenuTrigger,
} from '@/components/ui/dropdown-menu';
import { cn } from '@/lib/utils';
import type { WallCamera } from './types';

/** A camera that a tile can take. One that is on the wall already changes places with what the tile shows. */
export interface TileChoice {
  id: string;
  name: string;
  onWall: boolean;
}

const LONG_LIST = 'max-h-[min(20rem,var(--radix-dropdown-menu-content-available-height,20rem))] w-56 overflow-y-auto';

/** The menu hangs in the tile for React: a double click or a right click in it is not one on the tile. */
const ownClicks = {
  onDoubleClick: (e: React.MouseEvent) => e.stopPropagation(),
  onContextMenu: (e: React.MouseEvent) => { e.preventDefault(); e.stopPropagation(); },
};

function Choices({ choices, onChoose }: { choices: TileChoice[]; onChoose: (cameraId: string) => void }) {
  const { t } = useTranslation('common');
  return choices.map((c) => (
    <DropdownMenuItem key={c.id} textValue={c.name} onSelect={() => onChoose(c.id)}>
      <span className="truncate" title={c.name}>{c.name}</span>
      {c.onWall && <span className="ml-auto shrink-0 pl-3 text-xs text-muted-foreground">{t('WallCameraSidebar.camera.onWall')}</span>}
    </DropdownMenuItem>
  ));
}

/** An empty tile: only the mouse could fill it, by dragging a camera there. */
export function EmptyTileMenu({ index, compact, choices, onChoose }: {
  index: number;
  compact: boolean;
  choices: TileChoice[];
  onChoose: (cameraId: string) => void;
}) {
  const { t } = useTranslation('cameras');
  const label = t('WallCell.chooseForEmpty', { n: index + 1 });
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <button
          type="button"
          data-tile-menu=""
          aria-label={label}
          title={label}
          className={cn(
            'flex items-center justify-center rounded text-muted-foreground/50 hover:bg-accent hover:text-foreground focus-visible:text-foreground data-[state=open]:text-foreground',
            compact ? 'h-6 w-6' : 'h-10 w-10',
          )}
        >
          <Camera className={compact ? 'h-4 w-4' : 'h-6 w-6'} />
        </button>
      </DropdownMenuTrigger>
      <DropdownMenuContent className={LONG_LIST} {...ownClicks}>
        <Choices choices={choices} onChoose={onChoose} />
      </DropdownMenuContent>
    </DropdownMenu>
  );
}

interface TileMenuProps {
  camera: WallCamera;
  index: number;
  online: boolean;
  compact: boolean;
  choices: TileChoice[];
  /** Where the right button was pressed in the tile, or null. */
  pointer: { x: number; y: number } | null;
  onPointerClose: () => void;
  onChoose?: (cameraId: string) => void;
  onReplay?: (seconds: number) => void;
  onLiveView: () => void;
  onOpenDetail: () => void;
  onRemove: () => void;
}

/**
 * What a tile can do, in one menu: under its button, and at the pointer with the right mouse button. There was only
 * the second one, so without a mouse nobody got a replay, and no camera could be put into a chosen tile.
 */
export function WallTileMenu({
  camera, index, online, compact, choices, pointer, onPointerClose, onChoose, onReplay, onLiveView, onOpenDetail, onRemove,
}: TileMenuProps) {
  const { t } = useTranslation(['common', 'cameras']);
  const button = useRef<HTMLButtonElement>(null);
  const label = t('cameras:WallCell.tileMenu', { name: camera.name, n: index + 1 });
  const others = choices.filter((c) => c.id !== camera.id);

  const items = (
    <>
      <DropdownMenuLabel className="truncate py-1 text-xs font-medium text-muted-foreground" title={camera.name}>{camera.name}</DropdownMenuLabel>
      <DropdownMenuSeparator />
      {online && onReplay && (
        <>
          <DropdownMenuItem onSelect={() => onReplay(30)}><Rewind className="mr-2 h-3.5 w-3.5" /> {t('WallCell.menu.replayLast30s')}</DropdownMenuItem>
          <DropdownMenuItem onSelect={() => onReplay(60)}><Rewind className="mr-2 h-3.5 w-3.5" /> {t('WallCell.menu.replayLast1min')}</DropdownMenuItem>
          <DropdownMenuItem onSelect={() => onReplay(300)}><Rewind className="mr-2 h-3.5 w-3.5" /> {t('WallCell.menu.replayLast5min')}</DropdownMenuItem>
          <DropdownMenuSeparator />
        </>
      )}
      {online && <DropdownMenuItem onSelect={onLiveView}><Maximize2 className="mr-2 h-3.5 w-3.5" /> {t('WallCell.menu.openLiveView')}</DropdownMenuItem>}
      <DropdownMenuItem onSelect={onOpenDetail}><ExternalLink className="mr-2 h-3.5 w-3.5" /> {t('WallCell.menu.openDetailPage')}</DropdownMenuItem>
      {onChoose && others.length > 0 && (
        <DropdownMenuSub>
          <DropdownMenuSubTrigger><ArrowLeftRight className="mr-2 h-3.5 w-3.5" /> {t('cameras:WallCell.chooseOther')}</DropdownMenuSubTrigger>
          <DropdownMenuSubContent className={LONG_LIST} {...ownClicks}>
            <Choices choices={others} onChoose={onChoose} />
          </DropdownMenuSubContent>
        </DropdownMenuSub>
      )}
      {camera.ip_address && (
        <DropdownMenuLabel className="flex items-center py-1 text-xs font-normal text-muted-foreground"><Info className="mr-2 h-3 w-3" /> {camera.ip_address}</DropdownMenuLabel>
      )}
      <DropdownMenuSeparator />
      <DropdownMenuItem className="text-destructive focus:bg-destructive/10 focus:text-destructive" onSelect={onRemove}><X className="mr-2 h-3.5 w-3.5" /> {t('WallCell.menu.removeFromWall')}</DropdownMenuItem>
    </>
  );

  return (
    <>
      <DropdownMenu>
        <DropdownMenuTrigger asChild>
          <button
            ref={button}
            type="button"
            data-tile-menu=""
            aria-label={label}
            title={label}
            className={cn(
              'rounded bg-black/60 hover:bg-black/80 flex items-center justify-center text-white/80 hover:text-white',
              compact ? 'h-5 w-5' : 'h-6 w-6',
            )}
          >
            <MoreVertical className={compact ? 'h-2.5 w-2.5' : 'h-3 w-3'} />
          </button>
        </DropdownMenuTrigger>
        <DropdownMenuContent align="end" className="min-w-[180px]" {...ownClicks}>{items}</DropdownMenuContent>
      </DropdownMenu>
      {pointer && (
        <DropdownMenu open onOpenChange={(open) => { if (!open) onPointerClose(); }}>
          <DropdownMenuTrigger asChild>
            {/* "Fixed" counts from the tile here, whose style contains its layout; "absolute" counted from the button bar. */}
            <span aria-hidden="true" className="pointer-events-none fixed h-0 w-0" style={{ left: pointer.x, top: pointer.y }} />
          </DropdownMenuTrigger>
          <DropdownMenuContent
            align="start"
            sideOffset={0}
            className="min-w-[180px]"
            onCloseAutoFocus={(e) => { e.preventDefault(); button.current?.focus({ preventScroll: true }); }}
            {...ownClicks}
          >
            {items}
          </DropdownMenuContent>
        </DropdownMenu>
      )}
    </>
  );
}
