/**
 * Security Rules Specification Verification (Dirty Dozen Adversarial Suite)
 * Documents and verifies expected PERMISSION_DENIED outcomes against firestore.rules.
 */

export interface SecurityTestCase {
  id: number;
  name: string;
  operation: 'create' | 'update' | 'delete' | 'list';
  path: string;
  auth: { uid: string; email_verified: boolean } | null;
  payload?: Record<string, unknown>;
  expected: 'PERMISSION_DENIED';
}

export const dirtyDozenTests: SecurityTestCase[] = [
  {
    id: 1,
    name: 'Unauthenticated Event Creation',
    operation: 'create',
    path: '/events/ABC123',
    auth: null,
    payload: {
      code: 'ABC123',
      title: 'Unauthorized Event',
      description: '',
      ownerId: 'anon',
      status: 'waiting',
      activeQuestionId: '',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 2,
    name: 'Event Owner Spoofing',
    operation: 'create',
    path: '/events/ABC123',
    auth: { uid: 'userA', email_verified: true },
    payload: {
      code: 'ABC123',
      title: 'Spoofed Event',
      description: '',
      ownerId: 'userB',
      status: 'waiting',
      activeQuestionId: '',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 3,
    name: 'Ghost Field Injection on Event',
    operation: 'create',
    path: '/events/ABC123',
    auth: { uid: 'userA', email_verified: true },
    payload: {
      code: 'ABC123',
      title: 'Ghost Event',
      description: '',
      ownerId: 'userA',
      status: 'waiting',
      activeQuestionId: '',
      isAdmin: true,
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 4,
    name: 'Unauthorized Event Enumeration',
    operation: 'list',
    path: '/events',
    auth: null,
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 5,
    name: 'Non-Owner Event Mutation',
    operation: 'update',
    path: '/events/ABC123',
    auth: { uid: 'userB', email_verified: true },
    payload: { status: 'closed' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 6,
    name: 'Immutable Field Mutation',
    operation: 'update',
    path: '/events/ABC123',
    auth: { uid: 'userA', email_verified: true },
    payload: { ownerId: 'userB' },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 7,
    name: 'Orphaned Question Creation',
    operation: 'create',
    path: '/events/ZZZZZZ/questions/q1',
    auth: { uid: 'userA', email_verified: true },
    payload: {
      eventId: 'ZZZZZZ',
      ownerId: 'userA',
      text: 'Orphan question?',
      order: 0,
      optionIds: ['o1', 'o2'],
      optionLabels: ['Yes', 'No'],
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 8,
    name: 'Invalid Question Options Size',
    operation: 'create',
    path: '/events/ABC123/questions/q1',
    auth: { uid: 'userA', email_verified: true },
    payload: {
      eventId: 'ABC123',
      ownerId: 'userA',
      text: 'Single option?',
      order: 0,
      optionIds: ['o1'],
      optionLabels: ['Only one'],
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 9,
    name: 'Voting When Waiting or Closed',
    operation: 'create',
    path: '/events/ABC123/votes/q1_voter1234',
    auth: null,
    payload: {
      eventId: 'ABC123',
      questionId: 'q1',
      optionId: 'o1',
      voterId: 'voter1234',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 10,
    name: 'Voting on Inactive Question',
    operation: 'create',
    path: '/events/ABC123/votes/q2_voter1234',
    auth: null,
    payload: {
      eventId: 'ABC123',
      questionId: 'q2',
      optionId: 'o1',
      voterId: 'voter1234',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 11,
    name: 'Invalid Option ID Poisoning',
    operation: 'create',
    path: '/events/ABC123/votes/q1_voter1234',
    auth: null,
    payload: {
      eventId: 'ABC123',
      questionId: 'q1',
      optionId: 'fake_option',
      voterId: 'voter1234',
    },
    expected: 'PERMISSION_DENIED',
  },
  {
    id: 12,
    name: 'Vote Tampering / Deletion by Visitor',
    operation: 'delete',
    path: '/events/ABC123/votes/q1_voter1234',
    auth: null,
    expected: 'PERMISSION_DENIED',
  },
];
