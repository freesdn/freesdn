// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (C) 2024-2026 FreeSDN
/**
 * FreeSDN - AI Assistant Page
 *
 * Chat interface for the AI assistant module.
 * Features: conversation list sidebar, message thread, tool call visualization,
 * provider/model selector, markdown rendering.
 */

import { useState, useRef, useEffect, useCallback } from 'react';
import { useQuery, useMutation, useQueryClient } from '@tanstack/react-query';
import {
  Brain,
  Plus,
  Send,
  Trash2,
  ChevronDown,
  ChevronRight,
  Wrench,
  AlertCircle,
  Loader2,
  MessageSquare,
  Settings,
} from 'lucide-react';
import { Link } from 'react-router-dom';
import { useTranslation } from 'react-i18next';

import { api, getApiErrorMessage } from '@/lib/api';
import { parseApiError } from '@/lib/api/errors';
import { useAuthStore } from '@/stores/authStore';
import { useMaySetUpAi } from '@/components/auth/writeAccess';
import { useToast } from '@/hooks/use-toast';
import { Button } from '@/components/ui/button';
import { Input } from '@/components/ui/input';
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from '@/components/ui/select';
import {
  AlertDialog,
  AlertDialogAction,
  AlertDialogCancel,
  AlertDialogContent,
  AlertDialogDescription,
  AlertDialogFooter,
  AlertDialogHeader,
  AlertDialogTitle,
} from '@/components/ui/alert-dialog';
import { cn } from '@/lib/utils';
import { formatLocale, formatDateTime } from '@/lib/formatLocale';
import { useDocumentTitle } from '@/hooks/useDocumentTitle';
import { scrollBehavior } from '@/lib/motion';
import { pressable, PRESSABLE_FOCUS } from '@/lib/pressable';


// ─────────────────────────────────────────────────────────────────────────────
// Types
// ─────────────────────────────────────────────────────────────────────────────

/** The providers a conversation can use, by id; Ollama's name is translated. */
const PROVIDER_NAMES: Record<string, string> = { openai: 'OpenAI', anthropic: 'Anthropic', ollama: 'Ollama' };

interface ConversationSummary {
  id: string;
  title: string | null;
  provider: string;
  model: string;
  total_tokens: number;
  created_at: string;
  message_count: number;
}

interface Message {
  id: string;
  role: 'user' | 'assistant' | 'tool';
  content: string | null;
  tool_calls: ToolCallRecord[] | null;
  tool_call_id: string | null;
  tool_name: string | null;
  created_at: string;
}

interface ToolCallRecord {
  id: string;
  // Persisted shape is the OpenAI-style envelope: { id, type, function: { name, arguments } }
  // where `arguments` is a JSON-encoded string. Older/normalized rows may use flat name/arguments.
  type?: string;
  function?: {
    name?: string;
    arguments?: string;
  };
  name?: string;
  arguments?: Record<string, unknown>;
}

interface ConversationDetail extends ConversationSummary {
  messages: Message[];
}

interface ChatResponse {
  conversation_id: string;
  message: string;
  tool_calls_executed: string[];
  provider: string;
  model: string;
}


// ─────────────────────────────────────────────────────────────────────────────
// Tool call visualization
// ─────────────────────────────────────────────────────────────────────────────

function ToolCallPanel({ message }: { message: Message }) {
  const { t } = useTranslation('ai');
  const [expanded, setExpanded] = useState(false);

  if (message.role === 'assistant' && message.tool_calls && message.tool_calls.length > 0) {
    const toolCount = message.tool_calls.length;
    return (
      <div className="mt-2 rounded border border-violet-200 bg-violet-50 dark:border-violet-800 dark:bg-violet-950/30">
        <button
          aria-expanded={expanded}
          onClick={() => setExpanded(!expanded)}
          className="flex w-full items-center gap-2 px-3 py-2 text-xs text-violet-700 hover:bg-violet-100 dark:text-violet-300 dark:hover:bg-violet-900/30"
        >
          {expanded ? <ChevronDown className="h-3 w-3" /> : <ChevronRight className="h-3 w-3" />}
          <Wrench className="h-3 w-3" />
          <span>
            {toolCount > 1
              ? t('AIAssistantPage.toolCall.calledToolsPlural', { count: toolCount })
              : t('AIAssistantPage.toolCall.calledTools', { count: toolCount })}
          </span>
        </button>
        {expanded && (
          <div className="border-t border-violet-200 px-3 pb-3 pt-2 dark:border-violet-800">
            {message.tool_calls.map((tc) => {
              const name = tc.function?.name ?? tc.name ?? '';
              let args: unknown = tc.arguments;
              if (tc.function?.arguments !== undefined) {
                try {
                  args = JSON.parse(tc.function.arguments || '{}');
                } catch {
                  // Leave raw string if it isn't valid JSON
                  args = tc.function.arguments;
                }
              }
              return (
                <div key={tc.id} className="mt-2 text-xs">
                  <span className="font-mono font-semibold text-violet-700 dark:text-violet-300">{name}</span>
                  <pre className="mt-1 overflow-x-auto rounded bg-violet-100 p-2 text-xs text-violet-800 dark:bg-violet-900/50 dark:text-violet-200">
                    {JSON.stringify(args, null, 2)}
                  </pre>
                </div>
              );
            })}
          </div>
        )}
      </div>
    );
  }

  if (message.role === 'tool') {
    return (
      <div className="mt-2 rounded border border-success/30 bg-success/10 px-3 py-2">
        <div className="flex items-center gap-2 text-xs text-success">
          <Wrench className="h-3 w-3" />
          <span className="font-mono font-semibold">{message.tool_name}</span>
          <span className="text-muted-foreground">{t('AIAssistantPage.toolCall.result')}</span>
        </div>
        {message.content && (
          <pre className="mt-1 max-h-32 overflow-auto text-xs text-success">{message.content}</pre>
        )}
      </div>
    );
  }

  return null;
}


// ─────────────────────────────────────────────────────────────────────────────
// Message bubble
// ─────────────────────────────────────────────────────────────────────────────

function MessageBubble({ message }: { message: Message }) {
  const { t } = useTranslation('ai');
  const isUser = message.role === 'user';
  const isAssistant = message.role === 'assistant';
  const isTool = message.role === 'tool';

  if (isTool) {
    return <ToolCallPanel message={message} />;
  }

  return (
    <div className={cn('flex gap-3', isUser && 'flex-row-reverse')}>
      <div
        className={cn(
          'flex h-8 w-8 flex-shrink-0 items-center justify-center rounded-full text-xs font-semibold',
          isUser
            ? 'bg-primary text-primary-foreground'
            : 'bg-violet-100 text-violet-700 dark:bg-violet-900 dark:text-violet-300'
        )}
      >
        {isUser ? 'U' : <Brain className="h-4 w-4" />}
      </div>
      <div className={cn('flex max-w-[80%] flex-col', isUser && 'items-end')}>
        <div
          className={cn(
            'rounded-lg px-4 py-2.5 text-sm',
            isUser
              ? 'bg-primary text-primary-foreground'
              : 'bg-muted text-foreground'
          )}
        >
          {isAssistant && !message.content && message.tool_calls ? (
            <span className="text-muted-foreground italic">{t('AIAssistantPage.message.usingTools')}</span>
          ) : (
            <p className="whitespace-pre-wrap break-words">{message.content}</p>
          )}
        </div>
        {isAssistant && <ToolCallPanel message={message} />}
        <span className="mt-1 text-xs text-muted-foreground">
          {formatDateTime(new Date(message.created_at), 'time')}
        </span>
      </div>
    </div>
  );
}


// ─────────────────────────────────────────────────────────────────────────────
// Conversation sidebar item
// ─────────────────────────────────────────────────────────────────────────────

function ConversationItem({
  conv,
  isActive,
  onSelect,
  onDelete,
}: {
  conv: ConversationSummary;
  isActive: boolean;
  onSelect: () => void;
  onDelete: () => void;
}) {
  const { t } = useTranslation('ai');
  return (
    <div
      className={cn(
        'group flex cursor-pointer items-center gap-2 rounded-md px-3 py-2 text-sm transition-colors',
        PRESSABLE_FOCUS,
        isActive
          ? 'bg-violet-100 text-violet-900 dark:bg-violet-900/40 dark:text-violet-100'
          : 'hover:bg-muted'
      )}
      onClick={onSelect}
      {...pressable(onSelect, { role: 'group', label: conv.title || t('AIAssistantPage.conversation.untitled') })}
      aria-current={isActive ? 'true' : undefined}
    >
      <MessageSquare className="h-3.5 w-3.5 flex-shrink-0 text-muted-foreground" />
      <span title={conv.title || t('AIAssistantPage.conversation.untitled')} className="flex-1 truncate">
        {conv.title || t('AIAssistantPage.conversation.untitled')}
      </span>
      <button aria-label={t('AIAssistantPage.conversation.deleteNamed', { name: conv.title || t('AIAssistantPage.conversation.untitled') })}
        onClick={(e) => {
          e.stopPropagation();
          onDelete();
        }}
        className="flex-shrink-0 rounded p-0.5 text-muted-foreground hover:text-destructive opacity-0 group-hover:opacity-100 focus-visible:opacity-100 group-focus-within:opacity-100 pointer-coarse:opacity-100"
      >
        <Trash2 className="h-3.5 w-3.5" />
      </button>
    </div>
  );
}


// ─────────────────────────────────────────────────────────────────────────────
// Main Page
// ─────────────────────────────────────────────────────────────────────────────

export default function AIAssistantPage() {
  const { t } = useTranslation('ai');
  useDocumentTitle(t('AIAssistantPage.title'));
  const { toast } = useToast();
  const queryClient = useQueryClient();
  const [activeConvId, setActiveConvId] = useState<string | null>(null);
  const [inputValue, setInputValue] = useState('');
  const [chosenProvider, setChosenProvider] = useState<string | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<string | null>(null);
  // Below md the conversation list and the chat take turns at full width; a
  // fixed 16rem list beside the chat left the chat about 120px on a phone.
  const [showList, setShowList] = useState(false);
  const messagesEndRef = useRef<HTMLDivElement>(null);
  const inputRef = useRef<HTMLInputElement>(null);
  // The server refuses a question, and the list, without this permission.
  const canChat = useAuthStore((s) => s.hasPermission('ai.chat'));
  const mayRead = useAuthStore((s) => s.hasPermission('settings:read'));
  const maySeeSettings = useMaySetUpAi() && mayRead;
  const canReadProviders = useAuthStore((s) => Boolean(s.user?.is_org_admin) || s.hasPermission('ai.admin'));

  // Load conversations list
  const { data: conversations = [], isLoading: isLoadingConversations, isError: conversationsFailed } = useQuery<ConversationSummary[]>({
    queryKey: ['ai-conversations'],
    queryFn: () => api.get('/ai/conversations').then((r) => r.data),
    enabled: canChat,
  });

  // Only an administrator may read which providers are enabled; for anyone else this stays undefined (not known).
  const { data: enabledProviders } = useQuery<{ provider: string; is_enabled: boolean }[], Error, string[]>({
    queryKey: ['ai-providers'],
    queryFn: () => api.get('/ai/providers').then((r) => r.data),
    enabled: canChat && canReadProviders,
    select: (rows) => rows.filter((row) => row.is_enabled).map((row) => row.provider),
  });
  const noProvider = enabledProviders?.length === 0;

  // Load active conversation messages
  const {
    data: activeConv,
    isLoading: isLoadingConv,
    isError: isConvError,
    error: convError,
    refetch: refetchConv,
  } = useQuery<ConversationDetail>({
    queryKey: ['ai-conversation', activeConvId],
    queryFn: () => api.get(`/ai/conversations/${activeConvId}`).then((r) => r.data),
    enabled: !!activeConvId,
  });

  // The provider picked, else for a new conversation one that is enabled, or
  // the one last used when that list may not be read.
  const pickedIsUsable = activeConvId !== null || !enabledProviders || enabledProviders.includes(chosenProvider ?? '');
  const provider =
    (pickedIsUsable ? chosenProvider : null) ?? enabledProviders?.[0] ?? conversations[0]?.provider ?? 'openai';
  const providerOptions = Object.keys(PROVIDER_NAMES).filter(
    (id) => !enabledProviders || enabledProviders.includes(id) || id === provider,
  );

  // The conversation on show now, for an answer that arrives after another one was opened.
  const shownConvRef = useRef(activeConvId);
  useEffect(() => {
    shownConvRef.current = activeConvId;
  }, [activeConvId]);

  // Send message mutation
  const sendMutation = useMutation<ChatResponse, Error, { message: string; conversationId: string | null }>({
    mutationFn: ({ message, conversationId }) =>
      api
        .post('/ai/chat', {
          message,
          conversation_id: conversationId,
          provider,
        })
        .then((r) => r.data),
    onError: (err, { message, conversationId }) => {
      setInputValue((current) => current || message);
      // The server takes back a question nothing was done for, with its conversation if it was the first, and keeps
      // one whose tools already ran, without an answer: read what is there now.
      queryClient.invalidateQueries({ queryKey: ['ai-conversations'] });
      queryClient.invalidateQueries({ queryKey: ['ai-conversation'] });
      if (shownConvRef.current !== conversationId) {
        toast({
          title: t('AIAssistantPage.status.sendFailed'),
          description: getApiErrorMessage(err),
          variant: 'destructive',
        });
      }
    },
    onSuccess: (data, { conversationId }) => {
      if (shownConvRef.current === conversationId) setActiveConvId(data.conversation_id);
      queryClient.invalidateQueries({ queryKey: ['ai-conversations'] });
      queryClient.invalidateQueries({ queryKey: ['ai-conversation', data.conversation_id] });
    },
  });

  // Delete conversation mutation
  const deleteMutation = useMutation({
    mutationFn: (id: string) => api.delete(`/ai/conversations/${id}`),
    onSuccess: (_, id) => {
      if (activeConvId === id) setActiveConvId(null);
    },
    // Refused too: one that is gone already is still in the list.
    onSettled: () => queryClient.invalidateQueries({ queryKey: ['ai-conversations'] }),
    onError: (err) => {
      toast({
        title: t('common:error'),
        description: getApiErrorMessage(err, t('errors:internalServer')),
        variant: 'destructive',
      });
    },
  });

  // The conversation on show is gone: deleted elsewhere, or taken back with its failed first question. Trying again
  // cannot bring it back.
  const convIsGone = isConvError && parseApiError(convError).status === 404;
  useEffect(() => {
    if (!convIsGone) return;
    setActiveConvId(null);
    toast({ title: t('AIAssistantPage.conversation.gone') });
    queryClient.invalidateQueries({ queryKey: ['ai-conversations'] });
    // eslint-disable-next-line react-hooks/exhaustive-deps -- once for each conversation that is gone
  }, [convIsGone]);

  // Auto-scroll to latest message
  // Only when there is a thread to follow: on an empty page this scrolled the
  // whole layout and hid the chat header on a phone.
  useEffect(() => {
    if (!activeConv?.messages?.length) return;
    messagesEndRef.current?.scrollIntoView({ behavior: scrollBehavior(), block: 'nearest' });
  }, [activeConv?.messages]);

  // Keep the provider dropdown in sync with the active conversation's real
  // provider. An existing conversation is pinned to the provider it was
  // created with; if the dropdown showed a stale value, a follow-up message
  // would route to the wrong provider and 503. Backend defends against this
  // too, but reflecting the truth in the UI avoids confusing the operator.
  useEffect(() => {
    if (activeConv?.provider) {
      setChosenProvider(activeConv.provider);
    }
  }, [activeConv?.id, activeConv?.provider]);

  const handleSend = useCallback(() => {
    const msg = inputValue.trim();
    if (!msg || sendMutation.isPending || !canChat || noProvider) return;
    setInputValue('');
    sendMutation.mutate({ message: msg, conversationId: activeConvId });
  }, [inputValue, sendMutation, activeConvId, canChat, noProvider]);

  const handleKeyDown = (e: React.KeyboardEvent<HTMLInputElement>) => {
    // While an input method is open, Enter only takes the word that is being typed.
    if (e.key === 'Enter' && !e.shiftKey && !e.nativeEvent.isComposing) {
      e.preventDefault();
      handleSend();
    }
  };

  const handleNewConversation = () => {
    setActiveConvId(null);
    if (!sendMutation.isPending) sendMutation.reset();
    setShowList(false);
    inputRef.current?.focus();
  };

  const messages = activeConv?.messages ?? [];
  // "Thinking" and the error belong to the conversation the question was asked in.
  const sentFromHere = sendMutation.variables?.conversationId === activeConvId;
  // A thread that ends with a question or with what its tools returned. Its answer may still be on the way, asked from
  // another tab or before a reload, so the page does not claim that it failed.
  const lastMessage = messages[messages.length - 1];
  const hasNoAnswer = lastMessage !== undefined && (lastMessage.role !== 'assistant' || Boolean(lastMessage.tool_calls?.length));

  return (
    // The window less the top bar and the page padding (0.75rem on a phone, 1.5rem from sm, above and below).
    <div className="flex h-[calc(100dvh-5.5rem)] overflow-hidden sm:h-[calc(100dvh-7rem)]">
      {/* ── Sidebar ── */}
      <div
        className={cn(
          'flex-col border-r bg-background md:flex md:w-64 md:flex-shrink-0',
          showList ? 'flex w-full' : 'hidden',
        )}
      >
        <div className="flex items-center justify-between border-b px-4 py-3">
          <div className="flex items-center gap-2 text-sm font-semibold">
            <Brain className="h-4 w-4 text-violet-600" />
            {t('AIAssistantPage.title')}
          </div>
          <Button size="sm" variant="ghost" onClick={handleNewConversation} aria-label={t('AIAssistantPage.conversation.untitled')}>
            <Plus className="h-4 w-4" />
          </Button>
        </div>

        {/* Not ScrollArea: its content grows to the longest title, which pushed the delete buttons out of sight. */}
        <div className="min-h-0 flex-1 overflow-y-auto p-2">
          {isLoadingConversations ? (
            <div className="flex items-center justify-center py-8">
              <Loader2 className="h-5 w-5 animate-spin text-muted-foreground" />
            </div>
          ) : !canChat ? null : conversations.length === 0 ? (
            <p className="px-2 py-4 text-center text-xs text-muted-foreground" role={conversationsFailed ? 'alert' : undefined}>
              {/* A failed read is not "No conversations yet". */}
              {conversationsFailed ? t('common:StatsGrid.unavailable') : t('AIAssistantPage.conversation.empty')}
            </p>
          ) : (
            conversations.map((conv) => (
              <ConversationItem
                key={conv.id}
                conv={conv}
                isActive={conv.id === activeConvId}
                onSelect={() => {
                  setActiveConvId(conv.id);
                  setShowList(false);
                }}
                onDelete={() => setDeleteTarget(conv.id)}
              />
            ))
          )}
        </div>

        {/* Provider selector at bottom of sidebar */}
        <div className="border-t p-3">
          <div className="flex items-center justify-between">
            <span className="text-xs text-muted-foreground">{t('AIAssistantPage.provider.label')}</span>
            {maySeeSettings && (
              <Button asChild size="icon" variant="ghost" className="h-6 w-6">
                <Link to="/settings/ai" aria-label={t('common:settings')}>
                  <Settings className="h-3.5 w-3.5" />
                </Link>
              </Button>
            )}
          </div>
          <Select value={provider} onValueChange={setChosenProvider} disabled={!canChat || noProvider}>
            <SelectTrigger aria-label={t('AIAssistantPage.provider.label')} className="mt-1 h-7 text-xs">
              <SelectValue />
            </SelectTrigger>
            <SelectContent>
              {providerOptions.map((id) => (
                <SelectItem key={id} value={id}>
                  {id === 'ollama' ? t('AIAssistantPage.provider.ollamaLocal') : PROVIDER_NAMES[id]}
                </SelectItem>
              ))}
            </SelectContent>
          </Select>
        </div>
      </div>

      {/* ── Main chat area ── */}
      <div className={cn('min-w-0 flex-1 flex-col overflow-hidden md:flex', showList ? 'hidden' : 'flex')}>
        {/* Header */}
        <div className="flex items-center gap-2 border-b px-4 py-3 sm:px-6">
          <Button
            size="icon"
            variant="ghost"
            className="h-8 w-8 shrink-0 md:hidden"
            aria-label={t('AIAssistantPage.conversation.showList')}
            onClick={() => setShowList(true)}
          >
            <MessageSquare className="h-4 w-4" />
          </Button>
          <div className="flex min-w-0 items-center gap-3">
            <Brain className="h-5 w-5 shrink-0 text-primary" />
            <div className="min-w-0">
              <h1 title={activeConv?.title || t('AIAssistantPage.title')} className="truncate text-sm font-semibold">
                {activeConv?.title || t('AIAssistantPage.title')}
              </h1>
              {activeConv && (
                <p className="truncate text-xs text-muted-foreground">
                  {activeConv.provider} · {activeConv.model} ·{' '}
                  {t('AIAssistantPage.header.tokens', {
                    count: activeConv.total_tokens,
                    value: activeConv.total_tokens.toLocaleString(formatLocale()),
                  })}
                </p>
              )}
            </div>
          </div>
        </div>

        {/* Messages */}
        <div className="min-h-0 flex-1 overflow-y-auto px-4 py-4 sm:px-6">
          {isLoadingConv && activeConvId && (
            <div className="flex items-center justify-center h-64">
              <Loader2 className="h-8 w-8 animate-spin text-muted-foreground" />
            </div>
          )}
          {!isLoadingConv && isConvError && activeConvId && (
            <div role="alert" className="flex h-full flex-col items-center justify-center py-16 text-center">
              <AlertCircle className="mb-4 h-10 w-10 text-destructive" />
              <h2 className="text-base font-semibold">{t('AIAssistantPage.conversation.loadError')}</h2>
              <p className="mt-2 max-w-sm text-sm text-muted-foreground">
                {getApiErrorMessage(convError, t('errors:internalServer'))}
              </p>
              <Button variant="outline" size="sm" className="mt-4" onClick={() => refetchConv()}>
                {t('AIAssistantPage.conversation.retry')}
              </Button>
            </div>
          )}
          {!isLoadingConv && !isConvError && messages.length === 0 && (
            <div className="flex h-full flex-col items-center justify-center py-16 text-center">
              <Brain className="mb-4 h-12 w-12 text-violet-200 dark:text-violet-800" />
              <h2 className="text-lg font-semibold">{t('AIAssistantPage.hero.title')}</h2>
              <p className="mt-2 max-w-sm text-sm text-muted-foreground">
                {t('AIAssistantPage.hero.description')}
              </p>
              <div className="mt-6 grid grid-cols-1 gap-2 text-left sm:grid-cols-2">
                {[
                  t('AIAssistantPage.suggestions.offlineDevices'),
                  t('AIAssistantPage.suggestions.activeAlerts'),
                  t('AIAssistantPage.suggestions.vlansOnSite'),
                  t('AIAssistantPage.suggestions.switchHealth'),
                ].map((suggestion) => (
                  <button
                    key={suggestion}
                    onClick={() => setInputValue(suggestion)}
                    disabled={!canChat || noProvider}
                    className="rounded-lg border px-3 py-2 text-xs text-muted-foreground transition-colors enabled:hover:border-primary/50 enabled:hover:text-foreground disabled:opacity-60"
                  >
                    {suggestion}
                  </button>
                ))}
              </div>
            </div>
          )}

          <div className="space-y-4">
            {messages.map((msg) => (
              <MessageBubble key={msg.id} message={msg} />
            ))}

            {hasNoAnswer && !(sentFromHere && (sendMutation.isPending || sendMutation.isError)) && (
              <p className="text-sm text-muted-foreground">{t('AIAssistantPage.message.noAnswer')}</p>
            )}

            {sendMutation.isPending && sentFromHere && (
              <div className="flex items-center gap-3">
                <div className="flex h-8 w-8 items-center justify-center rounded-full bg-violet-100 dark:bg-violet-900">
                  <Brain className="h-4 w-4 text-violet-600" />
                </div>
                <div role="status" className="flex items-center gap-2 rounded-lg bg-muted px-4 py-2.5 text-sm">
                  <Loader2 className="h-3.5 w-3.5 animate-spin text-muted-foreground" />
                  <span className="text-muted-foreground">{t('AIAssistantPage.status.thinking')}</span>
                </div>
              </div>
            )}

            {sendMutation.isError && sentFromHere && (
              <div role="alert" className="flex items-center gap-2 rounded-lg border border-destructive/20 bg-destructive/10 px-4 py-3 text-sm text-destructive">
                <AlertCircle className="h-4 w-4 flex-shrink-0" />
                <div>
                  <p>{getApiErrorMessage(sendMutation.error, t('AIAssistantPage.status.sendFailed'))}</p>
                  {/* The server answers a provider that is not set up with a bare 400. */}
                  {!enabledProviders && parseApiError(sendMutation.error).status === 400 && (
                    <p>{t('AIAssistantPage.status.providerHint')}</p>
                  )}
                </div>
              </div>
            )}

            <div ref={messagesEndRef} />
          </div>
          {/* The answer that just came, for a screen reader: it is one of many bubbles above. */}
          <p role="status" className="sr-only">
            {!sendMutation.isPending && sendMutation.data?.conversation_id === activeConvId ? sendMutation.data?.message : null}
          </p>
        </div>

        {/* Input area */}
        <div className="border-t px-4 py-4 sm:px-6">
          <div className="flex gap-2">
            <Input
              ref={inputRef}
              value={inputValue}
              onChange={(e) => setInputValue(e.target.value)}
              onKeyDown={handleKeyDown}
              aria-label={t('AIAssistantPage.input.placeholder')}
              placeholder={t('AIAssistantPage.input.placeholder')}
              // Not disabled while the assistant works: that takes the keyboard's place away.
              readOnly={sendMutation.isPending}
              disabled={!canChat || noProvider}
              className={cn('flex-1', sendMutation.isPending && 'opacity-60')}
            />
            <Button
              aria-label={t('AIAssistantPage.input.send')}
              onClick={handleSend}
              disabled={!inputValue.trim() || sendMutation.isPending || !canChat || noProvider}
              className="bg-violet-600 hover:bg-violet-700"
            >
              {sendMutation.isPending ? (
                <Loader2 className="h-4 w-4 animate-spin" />
              ) : (
                <Send className="h-4 w-4" />
              )}
            </Button>
          </div>
          <p className="mt-2 text-xs text-muted-foreground">
            {!canChat ? (
              t('AIAssistantPage.input.needsPermission')
            ) : noProvider ? (
              <>
                {t('AIAssistantPage.input.noProvider')}{' '}
                {maySeeSettings && (
                  <Link to="/settings/ai" className="text-primary hover:underline">
                    {t('AIAssistantPage.input.setUpProvider')}
                  </Link>
                )}
              </>
            ) : (
              t('AIAssistantPage.input.hint')
            )}
          </p>
        </div>
      </div>

      {/* Delete confirmation dialog */}
      <AlertDialog open={!!deleteTarget} onOpenChange={() => setDeleteTarget(null)}>
        <AlertDialogContent>
          <AlertDialogHeader>
            <AlertDialogTitle className="wrap-break-word">
              {t('AIAssistantPage.deleteDialog.title', {
                name: conversations.find((conv) => conv.id === deleteTarget)?.title || t('AIAssistantPage.conversation.untitled'),
              })}
            </AlertDialogTitle>
            <AlertDialogDescription>
              {t('AIAssistantPage.deleteDialog.description')}
            </AlertDialogDescription>
          </AlertDialogHeader>
          <AlertDialogFooter>
            <AlertDialogCancel>{t('AIAssistantPage.deleteDialog.cancel')}</AlertDialogCancel>
            <AlertDialogAction
              onClick={() => {
                if (deleteTarget) deleteMutation.mutate(deleteTarget);
                setDeleteTarget(null);
              }}
              className="bg-destructive text-destructive-foreground hover:bg-destructive/90"
            >
              {t('AIAssistantPage.deleteDialog.confirm')}
            </AlertDialogAction>
          </AlertDialogFooter>
        </AlertDialogContent>
      </AlertDialog>
    </div>
  );
}
