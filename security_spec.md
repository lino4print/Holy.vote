# Security Specification & Payload-First TDD

## 1. Data Invariants
1. **Event Ownership**: Only a Google-authenticated, email-verified organizer (`request.auth.uid`) can create, update, list, or delete their own `events/{eventId}` documents. Visitors and non-owners can only `get` a specific event if they already know its 6-character `eventId` room code (no public `list` of events).
2. **Question Ownership**: A `Question` cannot exist without an existing parent `Event` owned by `request.auth.uid`. Only the parent event owner can create, update, or delete questions. Anyone with the event code can read questions for that event.
3. **Vote Integrity & Duplicate Prevention**:
   - Audience participants do not need an account to cast a vote (`create` on `/events/{eventId}/votes/{voteId}`).
   - A vote is ONLY accepted if:
     - The parent event exists and its `status == 'open'`.
     - The vote's `questionId` equals the parent event's `activeQuestionId`.
     - The referenced question exists and `optionId` is present in `question.optionIds`.
     - The document ID strictly equals `questionId + '_' + voterId` (preventing duplicate votes per `(questionId, voterId)` pair).
     - `createdAt == request.time`.
   - Visitors can NEVER update or delete votes. Only the authenticated parent event owner can delete votes (for resetting votes or deleting an event).
4. **PII Isolation**: No email addresses, phone numbers, or user PII are stored in `events`, `questions`, or `votes`.

## 2. The "Dirty Dozen" Payloads (Expected: PERMISSION_DENIED)
1. **Unauthenticated Event Creation**: Unauthenticated client tries to `create` `/events/ABC123`.
2. **Event Owner Spoofing**: User A tries to `create` `/events/ABC123` with `ownerId: "userB"`.
3. **Ghost Field Injection on Event**: Owner tries to `create` `/events/ABC123` with an extra field `isAdmin: true`.
4. **Unauthorized Event Enumeration**: Unauthenticated user tries to `list` `/events` without `ownerId == request.auth.uid`.
5. **Non-Owner Event Mutation**: User B tries to `update` User A's `/events/ABC123` to set `status: "closed"`.
6. **Immutable Field Mutation**: Owner tries to `update` `/events/ABC123` to change `ownerId` or `createdAt`.
7. **Orphaned Question Creation**: User tries to `create` a question under a non-existent event `/events/ZZZZZZ/questions/q1`.
8. **Invalid Question Options Size**: Owner tries to `create` a question with only 1 option (`optionIds.size() == 1`).
9. **Voting When Closed/Waiting**: Participant tries to `create` a vote when `event.status != 'open'`.
10. **Voting on Inactive Question**: Participant tries to `create` a vote for `q2` while `event.activeQuestionId == 'q1'`.
11. **Invalid Option ID Poisoning**: Participant tries to `create` a vote with `optionId: "fake_opt"` not in `question.optionIds`.
12. **Vote Tampering / Deletion by Visitor**: Unauthenticated visitor tries to `update` or `delete` an existing vote in `/events/ABC123/votes/q1_voter1`.
