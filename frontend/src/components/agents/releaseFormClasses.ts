// Styling for the release workflow forms, matching ReleaseCataloguePanel (publication, promotion, deletion,
// intent recovery). Classes only: the workflows keep their native controls and their own behaviour.
export const releaseControlClassName =
  'h-10 w-full max-w-xl rounded-md border border-input bg-background px-3 text-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50 [&[readonly]]:bg-muted';
export const releaseTextareaClassName =
  'min-h-24 w-full max-w-xl rounded-md border border-input bg-background px-3 py-2 text-sm focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50';
export const releaseFileClassName =
  'block w-full max-w-xl text-sm file:mr-3 file:min-h-10 file:rounded-md file:border file:border-input file:bg-background file:px-3 file:text-sm file:font-medium file:text-foreground hover:file:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:cursor-not-allowed disabled:opacity-50';
export const releaseButtonClassName =
  'inline-flex min-h-10 items-center justify-center rounded-md border border-input bg-background px-3 py-2 text-sm font-medium transition-colors hover:bg-accent focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring disabled:pointer-events-none disabled:opacity-50';
export const releaseLabelClassName = 'mb-1 block text-sm font-medium';
export const releaseCheckLabelClassName = 'flex min-h-6 cursor-pointer items-center gap-2 text-sm';
export const releaseCheckboxClassName =
  'h-4 w-4 shrink-0 cursor-pointer accent-primary focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-ring';
