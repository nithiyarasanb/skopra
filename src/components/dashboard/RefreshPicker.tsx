import { RefreshCw } from "lucide-react";
import { Button } from "@/components/ui/button";
import {
  Select,
  SelectContent,
  SelectItem,
  SelectTrigger,
  SelectValue,
} from "@/components/ui/select";

export function RefreshPicker({
  intervalSecs,
  onIntervalChange,
  onRefreshNow,
  loading,
}: {
  intervalSecs: number;
  onIntervalChange: (secs: number) => void;
  onRefreshNow: () => void;
  loading?: boolean;
}) {
  return (
    <div className="flex items-center gap-1.5">
      <Select
        value={String(intervalSecs)}
        onValueChange={(v) => onIntervalChange(Number(v))}
      >
        <SelectTrigger className="w-24 h-8 text-xs" aria-label="Auto refresh cadence">
          <SelectValue placeholder="Refresh" />
        </SelectTrigger>
        <SelectContent>
          <SelectItem value="0">Off</SelectItem>
          <SelectItem value="5">5s</SelectItem>
          <SelectItem value="10">10s</SelectItem>
          <SelectItem value="30">30s</SelectItem>
        </SelectContent>
      </Select>
      <Button
        size="sm"
        variant="outline"
        onClick={onRefreshNow}
        disabled={loading}
        aria-label="Refresh panels"
      >
        <RefreshCw className={`h-3.5 w-3.5 ${loading ? "animate-spin" : ""}`} />
      </Button>
    </div>
  );
}
