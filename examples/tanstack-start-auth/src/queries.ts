import { queryOptions } from "@tanstack/react-query";
import { getOverview } from "~/functions";

export const overviewQuery = queryOptions({ queryKey: ["overview"], queryFn: () => getOverview() });
