import { z } from "zod";

export const responseMeta = z.object({
  request_id: z.uuid(),
  next_cursor: z.string().nullable(),
});
