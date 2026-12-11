/** establishedByNote explains each way an identity is established, for a title or a legend. */
export const establishedByNote: Record<string, string> = {
  authentication: "Authentication established it: the record's user, else the identity it authenticated as.",
  actor: 'An application named it as the actor of an event with no authenticated identity.',
};

export const gapReason: Record<string, string> = {
  no_stream: 'Publishes no audit stream',
  no_source: 'No source follows it',
  not_live: 'Its source is not following',
};
