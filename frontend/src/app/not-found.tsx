import Link from "next/link";
import { ShieldAlert } from "lucide-react";
import { Button } from "@/components/ui/button";
import { Card, CardContent } from "@/components/ui/card";

export default function NotFound() {
  return (
    <div className="flex min-h-[60vh] items-center justify-center p-4">
      <Card className="w-full max-w-md text-center">
        <CardContent className="space-y-4 p-8">
          <div className="mx-auto flex size-11 items-center justify-center rounded-xl bg-white/[0.05] text-muted-foreground ring-1 ring-white/[0.06]">
            <ShieldAlert className="size-5" />
          </div>
          <div className="space-y-1">
            <h2 className="text-base font-medium text-foreground">
              Route Not Found
            </h2>
            <p className="text-xs text-muted-foreground">
              The requested SOC view does not exist or has moved.
            </p>
          </div>
          <Button size="sm" render={<Link href="/overview" />}>
            Return to Overview
          </Button>
        </CardContent>
      </Card>
    </div>
  );
}
