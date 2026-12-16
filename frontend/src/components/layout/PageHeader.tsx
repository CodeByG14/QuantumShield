interface PageHeaderProps {
  title: string;
  description?: string;
  action?: React.ReactNode;
  backAction?: React.ReactNode;
}

export function PageHeader({ title, description, action, backAction }: PageHeaderProps) {
  return (
    <div className="mb-8">
      {backAction && <div className="mb-3">{backAction}</div>}
      <div className="flex flex-col gap-4 sm:flex-row sm:items-start sm:justify-between">
        <div className="min-w-0">
          <h1 className="text-3xl font-bold text-text-0 break-words">{title}</h1>
          {description && (
            <p className="mt-2 text-text-2 max-w-2xl break-words">{description}</p>
          )}
        </div>
        {action && <div className="sm:ml-4 sm:flex-shrink-0">{action}</div>}
      </div>
    </div>
  );
}
