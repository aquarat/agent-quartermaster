package linscope

import (
	"encoding/json"
	"strings"

	"github.com/aquarat/agent-quartermaster/internal/linaccess"
)

// The tables that decide what a call needs (docs/LINEAR.md §3.1). Every root field of Query
// and Mutation in the embedded schema is in exactly one of queryRules / mutationRules (what
// it needs) or refusedRoots (why it is refused); a test checks this, so a refreshed schema
// cannot reach anything until a release classifies it.

// rule is what one root field needs. A mutation's level is at least comment.
type rule struct {
	level string
	caps  []string
	// check inspects a mutation's coerced arguments: it may add capabilities or refuse.
	check func(args map[string]any) (caps []string, refusal string)
}

func r(level string, caps ...string) rule { return rule{level: level, caps: caps} }

const (
	read    = linaccess.LevelRead
	comment = linaccess.LevelComment
	write   = linaccess.LevelWrite

	account     = linaccess.CapAccount
	files       = linaccess.CapFiles
	projects    = linaccess.CapProjects
	cycles      = linaccess.CapCycles
	move        = linaccess.CapMove
	del         = linaccess.CapDelete
	labels      = linaccess.CapLabels
	teamAdmin   = linaccess.CapTeamAdmin
	initiatives = linaccess.CapInitiatives
)

// Why a root field is refused whatever the grant. The first group is the owner's list of
// what is never proxied (decision 261215-140000-02, item 3); "unsupported" is what this
// release does not offer (deny by default; a later release may classify it).
const (
	whyKeys        = "API keys, access keys and OAuth applications are never proxied"
	whyWebhooks    = "webhooks are never proxied"
	whyIntegration = "integrations and their settings are never proxied"
	whyOrgAdmin    = "workspace administration (members, invites, roles, domains, SSO, billing) is never proxied"
	whyImport      = "imports and exports are never proxied"
	whyAudit       = "audit entries are never proxied"
	whySessions    = "sign-in and authentication sessions are never proxied"
	whyFetch       = "calls that make Linear fetch a URL the caller supplies are never proxied"
	whyIntrospect  = "introspection beyond __typename is never proxied"
	whyUnsupported = "not offered by aqmas in this release"
	whyAgentApp    = "agent sessions belong to OAuth agent applications; not offered through a personal key"
)

// moveCheck: an issue update that changes its team needs move.
func moveCheck(args map[string]any) ([]string, string) {
	if in, _ := args["input"].(map[string]any); in != nil && in["teamId"] != nil {
		return []string{move}, ""
	}
	return nil, ""
}

// loadedURLFields are input fields whose URL Linear loads itself (an icon, an avatar): refused
// in every mutation's arguments, at any depth. Other URL inputs of the allowed mutations are
// links Linear only shows (an attachment's url, a resource link, a schedule's external page) or
// name Linear's own upload (fileUploadDangerouslyDelete's assetUrl).
var loadedURLFields = map[string]bool{"iconUrl": true, "displayIconUrl": true, "avatarUrl": true}

// inputRule is what one input field of a mutation needs wherever it appears in the arguments,
// whatever the mutation: fields that turn an ordinary edit into something a capability (or
// nothing) covers.
type inputRule struct {
	caps    []string
	refusal string
	// set: the rule applies when the field is given at all, null included (a null trashed
	// restores); otherwise only when it has a value.
	set bool
}

var inputRules = map[string]inputRule{
	// The trash marker of an issue, document, project or initiative update: trashing an
	// archived one (Linear deletes it later) or taking it out of the trash.
	"trashed": {caps: []string{del}, set: true},
	// Who sees an issue: a sub-issue inheriting its parent's shared access is sharing.
	"inheritsSharedAccess": {caps: []string{teamAdmin}, set: true},
	// An initiative named from a comment, reaction, document, link or notification.
	"initiativeId":        {caps: []string{initiatives}},
	"initiativeUpdateId":  {caps: []string{initiatives}},
	"relatedInitiativeId": {caps: []string{initiatives}},
	// Delegating an issue to an agent starts that agent application's session.
	"delegateId": {refusal: "delegating an issue to an agent starts its agent session; " + whyAgentApp},
	// The workspace's sign-in and security settings, on a team.
	"securitySettings": {refusal: whyOrgAdmin, set: true},
	"scimManaged":      {refusal: whyOrgAdmin, set: true},
	"scimGroupName":    {refusal: whyOrgAdmin, set: true},
	// Slack integration settings and actions on a team or project.
	"slackChannelName":          {refusal: whyIntegration},
	"slackIssueComments":        {refusal: whyIntegration, set: true},
	"slackIssueStatuses":        {refusal: whyIntegration, set: true},
	"slackNewIssue":             {refusal: whyIntegration, set: true},
	"createOnSyncedSlackThread": {refusal: whyIntegration},
}

// maxArgDepth bounds how deep scanArgs looks; deeper arguments are refused, not skipped.
const maxArgDepth = 32

// scanArgs checks a mutation's coerced arguments, at any depth: a URL Linear would load, and
// inputRules. It returns the capabilities they add, or why the call is refused. The arguments
// come from gqlargs.Of, which leaves only objects, lists and scalars in them; a value of any
// other Go type is refused, never passed over.
func scanArgs(v any, depth int, caps map[string]bool) string {
	if depth > maxArgDepth {
		return "its arguments are nested too deeply for aqmas to check"
	}
	switch x := v.(type) {
	case map[string]any:
		for k, e := range x {
			if loadedURLFields[k] && e != nil {
				return k + " is a URL Linear loads; " + whyFetch
			}
			if r, ok := inputRules[k]; ok && (r.set || e != nil && e != false) {
				if r.refusal != "" {
					return k + ": " + r.refusal
				}
				for _, c := range r.caps {
					caps[c] = true
				}
			}
			if why := scanArgs(e, depth+1, caps); why != "" {
				return why
			}
		}
	case []any:
		for _, e := range x {
			if why := scanArgs(e, depth+1, caps); why != "" {
				return why
			}
		}
	case nil, string, bool, int, int64, float64, json.Number:
	default:
		return "its arguments have a form aqmas cannot check"
	}
	return ""
}

// selfCheck: a user's profile may be changed only as `me` (another user's is member
// management, workspace administration).
func selfCheck(args map[string]any) ([]string, string) {
	if args["id"] != "me" {
		return nil, "change only your own profile, as id \"me\"; " + whyOrgAdmin
	}
	return nil, ""
}

func withCheck(x rule, f func(map[string]any) ([]string, string)) rule {
	x.check = f
	return x
}

// queryRules: root fields of Query that a grant may reach.
var queryRules = map[string]rule{
	"_dummy":                     r(read),
	"administrableTeams":         r(read),
	"agentActivities":            r(read),
	"agentActivity":              r(read),
	"agentSession":               r(read),
	"agentSessions":              r(read),
	"agentSkill":                 r(read),
	"agentSkills":                r(read),
	"attachment":                 r(read),
	"attachmentIssue":            r(read),
	"attachmentSources":          r(read),
	"attachments":                r(read),
	"attachmentsForURL":          r(read),
	"comment":                    r(read),
	"comments":                   r(read),
	"customView":                 r(read, account),
	"customViewHasSubscribers":   r(read, account),
	"customViews":                r(read, account),
	"cycle":                      r(read),
	"cycles":                     r(read),
	"document":                   r(read),
	"documentContentHistory":     r(read),
	"documents":                  r(read),
	"emailIntakeAddress":         r(read, teamAdmin),
	"emailIntakeAddresses":       r(read, teamAdmin),
	"emoji":                      r(read),
	"emojis":                     r(read),
	"entityExternalLink":         r(read),
	"externalUser":               r(read),
	"externalUsers":              r(read),
	"favorite":                   r(read, account),
	"favorites":                  r(read, account),
	"inboxNotifications":         r(read, account),
	"initiative":                 r(read, initiatives),
	"initiativeFilterSuggestion": r(read, initiatives),
	"initiativeLabel":            r(read, initiatives),
	"initiativeLabels":           r(read, initiatives),
	"initiativeRelation":         r(read, initiatives),
	"initiativeRelations":        r(read, initiatives),
	"initiativeToProject":        r(read, initiatives),
	"initiativeToProjects":       r(read, initiatives),
	"initiativeUpdate":           r(read, initiatives),
	"initiativeUpdates":          r(read, initiatives),
	"initiatives":                r(read, initiatives),
	"issue":                      r(read),
	"issueFigmaFileKeySearch":    r(read),
	"issueFilterSuggestion":      r(read),
	"issueLabel":                 r(read),
	"issueLabels":                r(read),
	"issuePriorityValues":        r(read),
	"issueRelation":              r(read),
	"issueRelations":             r(read),
	"issueRepositorySuggestions": r(read),
	"issueSearch":                r(read),
	"issueTitleSuggestionFromCustomerRequest": r(read),
	"issueToRelease":            r(read),
	"issueToReleases":           r(read),
	"issueVcsBranchSearch":      r(read),
	"issues":                    r(read),
	"notification":              r(read, account),
	"notificationSubscription":  r(read, account),
	"notificationSubscriptions": r(read, account),
	"notifications":             r(read, account),
	"organization":              r(read),
	"organizationExists":        r(read),
	"project":                   r(read),
	"projectFilterSuggestion":   r(read),
	"projectLabel":              r(read),
	"projectLabels":             r(read),
	"projectMilestone":          r(read),
	"projectMilestones":         r(read),
	"projectRelation":           r(read),
	"projectRelations":          r(read),
	"projectStatus":             r(read),
	"projectStatuses":           r(read),
	"projectUpdate":             r(read),
	"projectUpdates":            r(read),
	"projects":                  r(read),
	"quotas":                    r(read),
	"rateLimitStatus":           r(read),
	"release":                   r(read),
	"releaseNote":               r(read),
	"releaseNotes":              r(read),
	"releasePipeline":           r(read),
	"releasePipelines":          r(read),
	"releaseSearch":             r(read),
	"releaseStage":              r(read),
	"releaseStages":             r(read),
	"releases":                  r(read),
	"searchDocuments":           r(read),
	"searchIssues":              r(read),
	"searchProjects":            r(read),
	"semanticSearch":            r(read),
	"slaConfigurations":         r(read),
	"team":                      r(read),
	"teamMembership":            r(read),
	"teamMemberships":           r(read),
	"teamPinnedResources":       r(read),
	"teamResourceSections":      r(read),
	"teams":                     r(read),
	"template":                  r(read),
	"templateSearch":            r(read),
	"templates":                 r(read),
	"templatesForIntegration":   r(read),
	"timeSchedule":              r(read),
	"timeSchedules":             r(read),
	"triageResponsibilities":    r(read),
	"triageResponsibility":      r(read),
	"user":                      r(read),
	"userSettings":              r(read, account),
	"userViewPreferences":       r(read, account),
	"users":                     r(read),
	"viewer":                    r(read),
	"workflowState":             r(read),
	"workflowStates":            r(read),
	"workspacePinnedResources":  r(read),
	"workspaceResourceSections": r(read),
}

// mutationRules: root fields of Mutation that a grant may reach.
var mutationRules = map[string]rule{
	"attachmentCreate":                              r(write),
	"attachmentDelete":                              r(write),
	"attachmentUpdate":                              r(write),
	"commentCreate":                                 r(comment),
	"commentDelete":                                 r(comment, del),
	"commentResolve":                                r(comment),
	"commentUnresolve":                              r(comment),
	"commentUpdate":                                 r(comment),
	"createInitiativeUpdateReminder":                r(write, initiatives),
	"createProjectUpdateReminder":                   r(write),
	"customViewCreate":                              r(write, account),
	"customViewDelete":                              r(write, account),
	"customViewUpdate":                              r(write, account),
	"cycleArchive":                                  r(write, cycles, del),
	"cycleCreate":                                   r(write, cycles),
	"cycleShiftAll":                                 r(write, cycles),
	"cycleStartUpcomingCycleToday":                  r(write, cycles),
	"cycleUpdate":                                   r(write, cycles),
	"documentCreate":                                r(write, projects),
	"documentDelete":                                r(write, projects, del),
	"documentShare":                                 r(write, teamAdmin),
	"documentUnarchive":                             r(write, projects, del),
	"documentUnshare":                               r(write, teamAdmin),
	"documentUpdate":                                r(write, projects),
	"documentUpdateGeneralAccess":                   r(write, teamAdmin),
	"documentUpdateWorkspaceAccess":                 r(write, teamAdmin),
	"emailIntakeAddressCreate":                      r(write, teamAdmin),
	"emailIntakeAddressDelete":                      r(write, teamAdmin),
	"emailIntakeAddressRefreshSesDomainStatus":      r(write, teamAdmin),
	"emailIntakeAddressRotate":                      r(write, teamAdmin),
	"emailIntakeAddressUpdate":                      r(write, teamAdmin),
	"entityExternalLinkCreate":                      r(write, projects),
	"entityExternalLinkDelete":                      r(write, projects),
	"entityExternalLinkUpdate":                      r(write, projects),
	"favoriteCreate":                                r(write, account),
	"favoriteDelete":                                r(write, account),
	"favoriteUpdate":                                r(write, account),
	"fileUpload":                                    r(write, files),
	"fileUploadDangerouslyDelete":                   r(write, files, del),
	"gitAutomationStateCreate":                      r(write, teamAdmin),
	"gitAutomationStateDelete":                      r(write, teamAdmin),
	"gitAutomationStateUpdate":                      r(write, teamAdmin),
	"gitAutomationTargetBranchCreate":               r(write, teamAdmin),
	"gitAutomationTargetBranchDelete":               r(write, teamAdmin),
	"gitAutomationTargetBranchUpdate":               r(write, teamAdmin),
	"inboxNotificationUpdate":                       r(write, account),
	"initiativeAddLabel":                            r(write, initiatives),
	"initiativeArchive":                             r(write, initiatives, del),
	"initiativeCreate":                              r(write, initiatives),
	"initiativeDelete":                              r(write, initiatives, del),
	"initiativeLabelCreate":                         r(write, initiatives, labels),
	"initiativeLabelDelete":                         r(write, initiatives, labels),
	"initiativeLabelRestore":                        r(write, initiatives, labels),
	"initiativeLabelRetire":                         r(write, initiatives, labels),
	"initiativeLabelUpdate":                         r(write, initiatives, labels),
	"initiativeRelationCreate":                      r(write, initiatives),
	"initiativeRelationDelete":                      r(write, initiatives),
	"initiativeRelationUpdate":                      r(write, initiatives),
	"initiativeRemoveLabel":                         r(write, initiatives),
	"initiativeToProjectCreate":                     r(write, initiatives),
	"initiativeToProjectDelete":                     r(write, initiatives),
	"initiativeToProjectUpdate":                     r(write, initiatives),
	"initiativeUnarchive":                           r(write, initiatives, del),
	"initiativeUpdate":                              r(write, initiatives),
	"initiativeUpdateArchive":                       r(write, initiatives, del),
	"initiativeUpdateCreate":                        r(write, initiatives),
	"initiativeUpdateUnarchive":                     r(write, initiatives, del),
	"initiativeUpdateUpdate":                        r(write, initiatives),
	"issueAddLabel":                                 r(write),
	"issueArchive":                                  r(write, del),
	"issueBatchCreate":                              r(write),
	"issueBatchUpdate":                              withCheck(r(write), moveCheck),
	"issueCreate":                                   r(write),
	"issueDelete":                                   r(write, del),
	"issueLabelCreate":                              r(write, labels),
	"issueLabelDelete":                              r(write, labels),
	"issueLabelRestore":                             r(write, labels),
	"issueLabelRetire":                              r(write, labels),
	"issueLabelUpdate":                              r(write, labels),
	"issueRelationCreate":                           r(write),
	"issueRelationDelete":                           r(write),
	"issueRelationUpdate":                           r(write),
	"issueReminder":                                 r(write, account),
	"issueRemoveLabel":                              r(write),
	"issueShare":                                    r(write, teamAdmin),
	"issueSubscribe":                                r(write),
	"issueToReleaseCreate":                          r(write),
	"issueToReleaseDelete":                          r(write),
	"issueToReleaseDeleteByIssueAndRelease":         r(write),
	"issueUnarchive":                                r(write, del),
	"issueUnshare":                                  r(write, teamAdmin),
	"issueUnsubscribe":                              r(write),
	"issueUpdate":                                   withCheck(r(write), moveCheck),
	"notificationArchive":                           r(write, account),
	"notificationArchiveAll":                        r(write, account),
	"notificationCategoryChannelSubscriptionUpdate": r(write, account),
	"notificationMarkReadAll":                       r(write, account),
	"notificationMarkUnreadAll":                     r(write, account),
	"notificationSnoozeAll":                         r(write, account),
	"notificationSubscriptionCreate":                r(write, account),
	"notificationSubscriptionDelete":                r(write, account),
	"notificationSubscriptionUpdate":                r(write, account),
	"notificationUnarchive":                         r(write, account),
	"notificationUnsnoozeAll":                       r(write, account),
	"notificationUpdate":                            r(write, account),
	"projectAddLabel":                               r(write, projects),
	"projectArchive":                                r(write, projects, del),
	"projectCreate":                                 r(write, projects),
	"projectDelete":                                 r(write, projects, del),
	"projectLabelCreate":                            r(write, labels),
	"projectLabelDelete":                            r(write, labels),
	"projectLabelRestore":                           r(write, labels),
	"projectLabelRetire":                            r(write, labels),
	"projectLabelUpdate":                            r(write, labels),
	"projectMilestoneCreate":                        r(write, projects),
	"projectMilestoneDelete":                        r(write, projects, del),
	"projectMilestoneMove":                          r(write, projects, move),
	"projectMilestoneUpdate":                        r(write, projects),
	"projectRelationCreate":                         r(write, projects),
	"projectRelationDelete":                         r(write, projects),
	"projectRelationUpdate":                         r(write, projects),
	"projectRemoveLabel":                            r(write, projects),
	"projectStatusArchive":                          r(write, labels),
	"projectStatusCreate":                           r(write, labels),
	"projectStatusUnarchive":                        r(write, labels),
	"projectStatusUpdate":                           r(write, labels),
	"projectUnarchive":                              r(write, projects, del),
	"projectUpdate":                                 r(write, projects),
	"projectUpdateArchive":                          r(write, del),
	"projectUpdateCreate":                           r(write),
	"projectUpdateDelete":                           r(write, del),
	"projectUpdateUnarchive":                        r(write, del),
	"projectUpdateUpdate":                           r(write),
	"reactionCreate":                                r(comment),
	"reactionDelete":                                r(comment),
	"teamCreate":                                    r(write, teamAdmin),
	"teamCyclesDelete":                              r(write, teamAdmin, cycles, del),
	"teamDelete":                                    r(write, teamAdmin, del),
	"teamKeyDelete":                                 r(write, teamAdmin),
	"teamMembershipCreate":                          r(write, teamAdmin),
	"teamMembershipDelete":                          r(write, teamAdmin),
	"teamMembershipUpdate":                          r(write, teamAdmin),
	"teamPinnedResourceCreate":                      r(write, teamAdmin),
	"teamPinnedResourceDelete":                      r(write, teamAdmin),
	"teamPinnedResourceUpdate":                      r(write, teamAdmin),
	"teamResourceSectionCreate":                     r(write, teamAdmin),
	"teamResourceSectionDelete":                     r(write, teamAdmin),
	"teamResourceSectionUpdate":                     r(write, teamAdmin),
	"teamUnarchive":                                 r(write, teamAdmin, del),
	"teamUpdate":                                    r(write, teamAdmin),
	"templateCreate":                                r(write, teamAdmin),
	"templateDelete":                                r(write, teamAdmin),
	"templateUpdate":                                r(write, teamAdmin),
	"timeScheduleCreate":                            r(write, teamAdmin),
	"timeScheduleDelete":                            r(write, teamAdmin),
	"timeScheduleUpdate":                            r(write, teamAdmin),
	"triageResponsibilityCreate":                    r(write, teamAdmin),
	"triageResponsibilityDelete":                    r(write, teamAdmin),
	"triageResponsibilityUpdate":                    r(write, teamAdmin),
	"userFlagUpdate":                                r(write, account),
	"userSettingsFlagsReset":                        r(write, account),
	"userSettingsUpdate":                            r(write, account),
	"userUpdate":                                    withCheck(r(write, account), selfCheck),
	"viewPreferencesCreate":                         r(write, account),
	"viewPreferencesDelete":                         r(write, account),
	"viewPreferencesUpdate":                         r(write, account),
	"workflowStateArchive":                          r(write, labels),
	"workflowStateCreate":                           r(write, labels),
	"workflowStateUpdate":                           r(write, labels),
}

// refusedRoots: root fields refused whatever the grant, with the reason ("Q." for Query,
// "M." for Mutation).
var refusedRoots = map[string]string{
	// Query
	"Q.__schema":                                   whyIntrospect,
	"Q.__type":                                     whyIntrospect,
	"Q.applicationInfo":                            whyKeys,
	"Q.archivedIntegrations":                       whyIntegration,
	"Q.auditEntries":                               whyAudit,
	"Q.auditEntryTypes":                            whyAudit,
	"Q.authenticationSessions":                     whySessions,
	"Q.availableUsers":                             whySessions,
	"Q.customer":                                   whyUnsupported,
	"Q.customerNeed":                               whyUnsupported,
	"Q.customerNeeds":                              whyUnsupported,
	"Q.customerStatus":                             whyUnsupported,
	"Q.customerStatuses":                           whyUnsupported,
	"Q.customerTier":                               whyUnsupported,
	"Q.customerTiers":                              whyUnsupported,
	"Q.customers":                                  whyUnsupported,
	"Q.dependencyPackageMetadata":                  whyUnsupported,
	"Q.integration":                                whyIntegration,
	"Q.integrationHasScopes":                       whyIntegration,
	"Q.integrationTemplate":                        whyIntegration,
	"Q.integrationTemplates":                       whyIntegration,
	"Q.integrations":                               whyIntegration,
	"Q.integrationsSettings":                       whyIntegration,
	"Q.issueImportCheckCSV":                        whyImport,
	"Q.issueImportCheckSync":                       whyImport,
	"Q.issueImportJqlCheck":                        whyImport,
	"Q.jiraProject":                                whyIntegration,
	"Q.jiraProjects":                               whyIntegration,
	"Q.latestReleaseByAccessKey":                   whyKeys,
	"Q.oauthApplication":                           whyKeys,
	"Q.oauthApplicationCodingSessionTrustedSource": whyKeys,
	"Q.oauthApplications":                          whyKeys,
	"Q.organizationInvite":                         whyOrgAdmin,
	"Q.organizationInviteDetails":                  whyOrgAdmin,
	"Q.organizationInvites":                        whyOrgAdmin,
	"Q.pushSubscriptionTest":                       whyUnsupported,
	"Q.recentReleasesByAccessKey":                  whyKeys,
	"Q.releasePipelineByAccessKey":                 whyKeys,
	"Q.roadmap":                                    whyUnsupported,
	"Q.roadmapToProject":                           whyUnsupported,
	"Q.roadmapToProjects":                          whyUnsupported,
	"Q.roadmaps":                                   whyUnsupported,
	"Q.ssoUrlFromEmail":                            whySessions,
	"Q.usageAlert":                                 whyOrgAdmin,
	"Q.usageAlerts":                                whyOrgAdmin,
	"Q.usageCreditBalance":                         whyOrgAdmin,
	"Q.usageSessions":                              whyOrgAdmin,
	"Q.usageSpend":                                 whyOrgAdmin,
	"Q.userSessions":                               whySessions,
	"Q.verifyGitHubEnterpriseServerInstallation":   whyIntegration,
	"Q.webhook":                                    whyWebhooks,
	"Q.webhooks":                                   whyWebhooks,
	// Mutation
	"M.agentActivityCreate":                       whyAgentApp,
	"M.agentSessionCreateOnComment":               whyAgentApp,
	"M.agentSessionCreateOnIssue":                 whyAgentApp,
	"M.agentSessionUpdate":                        whyAgentApp,
	"M.agentSessionUpdateExternalUrl":             whyAgentApp,
	"M.agentSkillCreate":                          whyUnsupported,
	"M.agentSkillDelete":                          whyUnsupported,
	"M.agentSkillUpdate":                          whyUnsupported,
	"M.airbyteIntegrationConnect":                 whyIntegration,
	"M.attachmentLinkDiscord":                     whyIntegration,
	"M.attachmentLinkFront":                       whyIntegration,
	"M.attachmentLinkGitHubIssue":                 whyIntegration,
	"M.attachmentLinkGitHubPR":                    whyIntegration,
	"M.attachmentLinkGitLabMR":                    whyIntegration,
	"M.attachmentLinkIntercom":                    whyIntegration,
	"M.attachmentLinkJiraIssue":                   whyIntegration,
	"M.attachmentLinkSalesforce":                  whyIntegration,
	"M.attachmentLinkSlack":                       whyIntegration,
	"M.attachmentLinkURL":                         whyFetch + " (attachmentLinkURL fetches the page through the workspace's integrations; attachmentCreate links a URL as it is)",
	"M.attachmentLinkZendesk":                     whyIntegration,
	"M.attachmentSyncToSlack":                     whyIntegration,
	"M.contactCreate":                             whyUnsupported,
	"M.createCsvExportReport":                     whyImport,
	"M.customerCreate":                            whyUnsupported,
	"M.customerDelete":                            whyUnsupported,
	"M.customerMerge":                             whyUnsupported,
	"M.customerNeedArchive":                       whyUnsupported,
	"M.customerNeedCreate":                        whyUnsupported,
	"M.customerNeedCreateFromAttachment":          whyUnsupported,
	"M.customerNeedDelete":                        whyUnsupported,
	"M.customerNeedUnarchive":                     whyUnsupported,
	"M.customerNeedUpdate":                        whyUnsupported,
	"M.customerStatusCreate":                      whyUnsupported,
	"M.customerStatusDelete":                      whyUnsupported,
	"M.customerStatusUpdate":                      whyUnsupported,
	"M.customerTierCreate":                        whyUnsupported,
	"M.customerTierDelete":                        whyUnsupported,
	"M.customerTierUpdate":                        whyUnsupported,
	"M.customerUnsync":                            whyUnsupported,
	"M.customerUpdate":                            whyUnsupported,
	"M.customerUpsert":                            whyUnsupported,
	"M.emailTokenUserAccountAuth":                 whySessions,
	"M.emailUnsubscribe":                          whySessions,
	"M.emailUserAccountAuthChallenge":             whySessions,
	"M.emojiCreate":                               whyUnsupported,
	"M.emojiDelete":                               whyUnsupported,
	"M.googleUserAccountAuth":                     whySessions,
	"M.imageUploadFromUrl":                        whyFetch,
	"M.importFileUpload":                          whyImport,
	"M.integrationArchive":                        whyIntegration,
	"M.integrationAsksConnectChannel":             whyIntegration,
	"M.integrationDelete":                         whyIntegration,
	"M.integrationDiscord":                        whyIntegration,
	"M.integrationFigma":                          whyIntegration,
	"M.integrationFront":                          whyIntegration,
	"M.integrationGitHubEnterpriseServerConnect":  whyIntegration,
	"M.integrationGitHubPersonal":                 whyIntegration,
	"M.integrationGithubCommitCreate":             whyIntegration,
	"M.integrationGithubConnect":                  whyIntegration,
	"M.integrationGithubImportConnect":            whyIntegration,
	"M.integrationGithubImportRefresh":            whyIntegration,
	"M.integrationGithubRemoveCodeAccess":         whyIntegration,
	"M.integrationGitlabConnect":                  whyIntegration,
	"M.integrationGitlabRotate":                   whyIntegration,
	"M.integrationGitlabTestConnection":           whyIntegration,
	"M.integrationGitlabUpdateRotationSettings":   whyIntegration,
	"M.integrationGitlabUpdateToken":              whyIntegration,
	"M.integrationGong":                           whyIntegration,
	"M.integrationGoogleSheets":                   whyIntegration,
	"M.integrationIntercom":                       whyIntegration,
	"M.integrationIntercomDelete":                 whyIntegration,
	"M.integrationIntercomSettingsUpdate":         whyIntegration,
	"M.integrationJiraPersonal":                   whyIntegration,
	"M.integrationLoom":                           whyIntegration,
	"M.integrationMicrosoftPersonalConnect":       whyIntegration,
	"M.integrationMicrosoftTeams":                 whyIntegration,
	"M.integrationRequest":                        whyIntegration,
	"M.integrationSalesforce":                     whyIntegration,
	"M.integrationSentryConnect":                  whyIntegration,
	"M.integrationSlack":                          whyIntegration,
	"M.integrationSlackAsks":                      whyIntegration,
	"M.integrationSlackCustomViewNotifications":   whyIntegration,
	"M.integrationSlackCustomerChannelLink":       whyIntegration,
	"M.integrationSlackImportEmojis":              whyIntegration,
	"M.integrationSlackOrAsksUpdateSlackTeamName": whyIntegration,
	"M.integrationSlackOrgProjectUpdatesPost":     whyIntegration,
	"M.integrationSlackPersonal":                  whyIntegration,
	"M.integrationSlackPost":                      whyIntegration,
	"M.integrationSlackProjectPost":               whyIntegration,
	"M.integrationTemplateCreate":                 whyIntegration,
	"M.integrationTemplateDelete":                 whyIntegration,
	"M.integrationZendesk":                        whyIntegration,
	"M.integrationsSettingsCreate":                whyIntegration,
	"M.integrationsSettingsUpdate":                whyIntegration,
	"M.issueExternalSyncDisable":                  whyIntegration,
	"M.issueImportCreateAsana":                    whyImport,
	"M.issueImportCreateCSVJira":                  whyImport,
	"M.issueImportCreateClubhouse":                whyImport,
	"M.issueImportCreateGithub":                   whyImport,
	"M.issueImportCreateJira":                     whyImport,
	"M.issueImportDelete":                         whyImport,
	"M.issueImportProcess":                        whyImport,
	"M.issueImportUpdate":                         whyImport,
	"M.jiraProjectBatchMigrate":                   whyImport,
	"M.logout":                                    whySessions,
	"M.logoutAllSessions":                         whySessions,
	"M.logoutOtherSessions":                       whySessions,
	"M.logoutSession":                             whySessions,
	"M.oauthApplicationArchive":                   whyKeys,
	"M.oauthApplicationCreate":                    whyKeys,
	"M.oauthApplicationRotateSecret":              whyKeys,
	"M.oauthApplicationRotateWebhookSecret":       whyKeys,
	"M.oauthApplicationUpdate":                    whyKeys,
	"M.organizationCancelDelete":                  whyOrgAdmin,
	"M.organizationDelete":                        whyOrgAdmin,
	"M.organizationDeleteChallenge":               whyOrgAdmin,
	"M.organizationDomainDelete":                  whyOrgAdmin,
	"M.organizationInviteCreate":                  whyOrgAdmin,
	"M.organizationInviteDelete":                  whyOrgAdmin,
	"M.organizationInviteUpdate":                  whyOrgAdmin,
	"M.organizationStartTrial":                    whyOrgAdmin,
	"M.organizationStartTrialForPlan":             whyOrgAdmin,
	"M.organizationUpdate":                        whyOrgAdmin,
	"M.projectExternalSyncDisable":                whyIntegration,
	"M.pushSubscriptionCreate":                    whySessions,
	"M.pushSubscriptionDelete":                    whySessions,
	"M.refreshGoogleSheetsData":                   whyIntegration,
	"M.releaseArchive":                            whyUnsupported,
	"M.releaseComplete":                           whyUnsupported,
	"M.releaseCompleteByAccessKey":                whyKeys,
	"M.releaseCreate":                             whyUnsupported,
	"M.releaseDelete":                             whyUnsupported,
	"M.releaseNoteCreate":                         whyUnsupported,
	"M.releaseNoteDelete":                         whyUnsupported,
	"M.releaseNoteUpdate":                         whyUnsupported,
	"M.releasePipelineArchive":                    whyUnsupported,
	"M.releasePipelineCreate":                     whyUnsupported,
	"M.releasePipelineDelete":                     whyUnsupported,
	"M.releasePipelineUnarchive":                  whyUnsupported,
	"M.releasePipelineUpdate":                     whyUnsupported,
	"M.releaseStageArchive":                       whyUnsupported,
	"M.releaseStageCreate":                        whyUnsupported,
	"M.releaseStageUnarchive":                     whyUnsupported,
	"M.releaseStageUpdate":                        whyUnsupported,
	"M.releaseSync":                               whyUnsupported,
	"M.releaseSyncByAccessKey":                    whyKeys,
	"M.releaseUnarchive":                          whyUnsupported,
	"M.releaseUpdate":                             whyUnsupported,
	"M.releaseUpdateByPipeline":                   whyUnsupported,
	"M.releaseUpdateByPipelineByAccessKey":        whyKeys,
	"M.resendOrganizationInvite":                  whyOrgAdmin,
	"M.resendOrganizationInviteByEmail":           whyOrgAdmin,
	"M.roadmapArchive":                            whyUnsupported,
	"M.roadmapCreate":                             whyUnsupported,
	"M.roadmapDelete":                             whyUnsupported,
	"M.roadmapToProjectCreate":                    whyUnsupported,
	"M.roadmapToProjectDelete":                    whyUnsupported,
	"M.roadmapToProjectUpdate":                    whyUnsupported,
	"M.roadmapUnarchive":                          whyUnsupported,
	"M.roadmapUpdate":                             whyUnsupported,
	"M.samlTokenUserAccountAuth":                  whySessions,
	"M.timeScheduleRefreshIntegrationSchedule":    whyIntegration,
	"M.timeScheduleUpsertExternal":                whyIntegration,
	"M.trackAnonymousEvent":                       whyUnsupported,
	"M.userChangeRole":                            whyOrgAdmin,
	"M.userDiscordConnect":                        whyIntegration,
	"M.userExternalUserDisconnect":                whyIntegration,
	"M.userRevokeAllSessions":                     whySessions,
	"M.userRevokeSession":                         whySessions,
	"M.userSuspend":                               whyOrgAdmin,
	"M.userUnlinkFromIdentityProvider":            whyOrgAdmin,
	"M.userUnsuspend":                             whyOrgAdmin,
	"M.webhookCreate":                             whyWebhooks,
	"M.webhookDelete":                             whyWebhooks,
	"M.webhookRotateSecret":                       whyWebhooks,
	"M.webhookUpdate":                             whyWebhooks,
	"M.workspacePinnedResourceCreate":             whyOrgAdmin,
	"M.workspacePinnedResourceDelete":             whyOrgAdmin,
	"M.workspacePinnedResourceUpdate":             whyOrgAdmin,
	"M.workspaceResourceSectionCreate":            whyOrgAdmin,
	"M.workspaceResourceSectionDelete":            whyOrgAdmin,
	"M.workspaceResourceSectionUpdate":            whyOrgAdmin,
}

// ---- nested fields ----

// Object types (and their Connection, Edge and Payload types) that a selection may never
// reach, by the start of their name, whatever the path to them.
var neverTypePrefixes = []struct{ prefix, why string }{
	{"AccessKey", whyKeys},
	{"Application", whyKeys},
	{"OAuthApplication", whyKeys},
	{"OauthClientApproval", whyKeys},
	{"AuditEntry", whyAudit},
	{"Auth", whySessions}, // AuthenticationSessionResponse, AuthOrganization, AuthResolverResponse, AuthUser
	{"EmailUserAccountAuth", whySessions},
	{"LogoutResponse", whySessions},
	{"PushSubscription", whySessions},
	{"SsoUrlFromEmail", whySessions},
	{"IdentityProvider", whyOrgAdmin},
	{"OrganizationDomain", whyOrgAdmin},
	{"OrganizationInvite", whyOrgAdmin},
	{"PaidSubscription", whyOrgAdmin},
	{"Usage", whyOrgAdmin},
	{"SesDomainIdentity", whyOrgAdmin},
	{"Integration", whyIntegration}, // Integration, IntegrationsSettings, IntegrationTemplate, ...
	{"GitHubIntegration", whyIntegration},
	{"GitHubCommitIntegration", whyIntegration},
	{"GitHubEnterpriseServer", whyIntegration},
	{"GitLabIntegration", whyIntegration},
	{"GithubTeam", whyIntegration},
	{"SlackAsksTeamSettings", whyIntegration},
	{"SlackChannelNameMapping", whyIntegration},
	{"JiraProject", whyIntegration},
	{"IssueImport", whyImport},
	{"Webhook", whyWebhooks},
	{"Customer", whyUnsupported},
	{"Roadmap", whyUnsupported},
}

// Object types that need a capability wherever they appear: initiatives are workspace-wide
// objects; the identity's own inbox, favourites, saved views, drafts and settings are its
// account.
func typeCaps(base string) []string {
	var out []string
	if strings.HasPrefix(base, "Initiative") {
		out = append(out, initiatives)
	}
	if strings.HasPrefix(base, "Notification") || strings.HasSuffix(base, "Notification") || strings.HasSuffix(base, "NotificationSubscription") ||
		strings.HasPrefix(base, "Favorite") || strings.HasPrefix(base, "CustomView") || strings.HasPrefix(base, "UserSettings") ||
		strings.HasPrefix(base, "ViewPreferences") || strings.HasPrefix(base, "Draft") {
		out = append(out, account)
	}
	return out
}

// neverFields are single fields refused wherever they are selected: join and calendar links
// that act as credentials, and the workspace's sign-in and security settings.
var neverFields = map[string]string{
	"User.inviteHash":                  "invite links are never proxied",
	"User.calendarHash":                "calendar feed links are never proxied",
	"UserSettings.calendarHash":        "calendar feed links are never proxied",
	"Team.inviteHash":                  "invite links are never proxied",
	"Team.cycleCalenderUrl":            "calendar feed links are never proxied",
	"Team.securitySettings":            whyOrgAdmin,
	"Organization.authSettings":        whyOrgAdmin,
	"Organization.securitySettings":    whyOrgAdmin,
	"Organization.allowedAuthServices": whyOrgAdmin,
}

// baseName strips the wrapper suffixes of a type name.
func baseName(t string) string {
	for _, s := range []string{"Connection", "Edge", "Payload"} {
		if b, ok := strings.CutSuffix(t, s); ok && b != "" {
			return b
		}
	}
	return t
}

// neverType says why an object type may never be selected, or "".
func neverType(t string) string {
	b := baseName(t)
	for _, p := range neverTypePrefixes {
		if strings.HasPrefix(b, p.prefix) || strings.HasPrefix(t, p.prefix) {
			return p.why
		}
	}
	return ""
}
