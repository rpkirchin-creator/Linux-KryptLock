declare global {
  interface Window {
    /** File System Access API: modern native file picker. */
    showOpenFilePicker?: (
      options?: {
        multiple?: boolean;
        startIn?: string;
        types?: Array<{
          description: string;
          accept: Record<string, string[]>;
        }>;
      }
    ) => Promise<Array<{ getFile: () => Promise<File> }>>;
  }
}

export {};