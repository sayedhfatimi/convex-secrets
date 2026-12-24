import { cronJobs } from "convex/server";
import { internal } from "./_generated/api";

const crons = cronJobs();

// Events are kept 90 days; `pruneEvents` deletes older ones, 500 a call.
crons.daily(
  "prune secrets events",
  { hourUTC: 3, minuteUTC: 30 },
  internal.readmeExamples.pruneEvents,
);

export default crons;
