# Advanced hunting columns

Column names and types copied from Microsoft Learn on 28/12/2026. Columns change: open the live page before you report a name as wrong. ActionType values are not listed here, because Learn directs readers to the in-portal schema reference for them.

## AlertEvidence

Source: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-alertevidence-table

`Timestamp` datetime, `AlertId` string, `Title` string, `Categories` string, `AttackTechniques` string, `ServiceSource` string, `DetectionSource` string, `EntityType` string, `EvidenceRole` string, `EvidenceDirection` string, `FileName` string, `FolderPath` string, `SHA1` string, `SHA256` string, `FileSize` long, `ThreatFamily` string, `RemoteIP` string, `RemoteUrl` string, `AccountName` string, `AccountDomain` string, `AccountSid` string, `AccountObjectId` string, `AccountUpn` string, `DeviceId` string, `DeviceName` string, `LocalIP` string, `NetworkMessageId` string, `EmailSubject` string, `Application` string, `ApplicationId` int, `OAuthApplicationId` string, `ProcessCommandLine` string, `RegistryKey` string, `RegistryValueName` string, `RegistryValueData` string, `AdditionalFields` string, `Severity` string, `CloudResource` string, `CloudPlatform` string, `ResourceType` string, `ResourceID` string, `SubscriptionId` string

## AlertInfo

Source: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-alertinfo-table

`Timestamp` datetime, `AlertId` string, `Title` string, `Category` string, `Severity` string, `ServiceSource` string, `DetectionSource` string, `AttackTechniques` string

## CloudAppEvents

Source: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-cloudappevents-table

`Timestamp` datetime, `ActionType` string, `Application` string, `ApplicationId` int, `AppInstanceId` int, `AccountObjectId` string, `AccountId` string, `AccountDisplayName` string, `IsAdminOperation` bool, `DeviceType` string, `OSPlatform` string, `IPAddress` string, `IsAnonymousProxy` boolean, `CountryCode` string, `City` string, `Isp` string, `UserAgent` string, `ActivityType` string, `ActivityObjects` dynamic, `ObjectName` string, `ObjectType` string, `ObjectId` string, `ReportId` string, `AccountType` string, `IsExternalUser` boolean, `IsImpersonated` boolean, `IPTags` dynamic, `IPCategory` string, `UserAgentTags` dynamic, `RawEventData` dynamic, `AdditionalFields` dynamic, `LastSeenForUser` dynamic, `UncommonForUser` dynamic, `AuditSource` string, `SessionData` dynamic, `OAuthAppId` string

## DeviceEvents

Source: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceevents-table

`Timestamp` datetime, `DeviceId` string, `DeviceName` string, `ActionType` string, `FileName` string, `FolderPath` string, `SHA1` string, `SHA256` string, `MD5` string, `FileSize` long, `AccountDomain` string, `AccountName` string, `AccountSid` string, `RemoteUrl` string, `RemoteDeviceName` string, `ProcessId` long, `ProcessCommandLine` string, `ProcessCreationTime` datetime, `ProcessTokenElevation` string, `LogonId` long, `RegistryKey` string, `RegistryValueName` string, `RegistryValueData` string, `RemoteIP` string, `RemotePort` int, `LocalIP` string, `LocalPort` int, `FileOriginUrl` string, `FileOriginIP` string, `InitiatingProcessSHA1` string, `InitiatingProcessSHA256` string, `InitiatingProcessMD5` string, `InitiatingProcessFileName` string, `InitiatingProcessFileSize` long, `InitiatingProcessFolderPath` string, `InitiatingProcessId` long, `InitiatingProcessCommandLine` string, `InitiatingProcessCreationTime` datetime, `InitiatingProcessAccountDomain` string, `InitiatingProcessAccountName` string, `InitiatingProcessAccountSid` string, `InitiatingProcessAccountUpn` string, `InitiatingProcessAccountObjectId` string, `InitiatingProcessVersionInfoCompanyName` string, `InitiatingProcessVersionInfoProductName` string, `InitiatingProcessVersionInfoProductVersion` string, `InitiatingProcessVersionInfoInternalFileName` string, `InitiatingProcessVersionInfoOriginalFileName` string, `InitiatingProcessVersionInfoFileDescription` string, `InitiatingProcessParentId` long, `InitiatingProcessParentFileName` string, `InitiatingProcessParentCreationTime` datetime, `InitiatingProcessLogonId` long, `ReportId` long, `AppGuardContainerId` string, `AdditionalFields` string, `InitiatingProcessSessionId` long, `IsInitiatingProcessRemoteSession` bool, `InitiatingProcessRemoteSessionDeviceName` string, `InitiatingProcessRemoteSessionIP` string, `CreatedProcessSessionId` long, `IsProcessRemoteSession` bool, `ProcessRemoteSessionDeviceName` string, `ProcessRemoteSessionIP` string, `InitiatingProcessUniqueId` string

## DeviceFileCertificateInfo

Source: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefilecertificateinfo-table

`Timestamp` datetime, `DeviceId` string, `DeviceName` string, `SHA1` string, `IsSigned` bool, `SignatureType` string, `Signer` string, `SignerHash` string, `Issuer` string, `IssuerHash` string, `CertificateSerialNumber` string, `CrlDistributionPointUrls` string, `CertificateCreationTime` datetime, `CertificateExpirationTime` datetime, `CertificateCountersignatureTime` datetime, `IsTrusted` bool, `IsRootSignerMicrosoft` boolean, `ReportId` long

## DeviceFileEvents

Source: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicefileevents-table

`Timestamp` datetime, `DeviceId` string, `DeviceName` string, `ActionType` string, `FileName` string, `FolderPath` string, `SHA1` string, `SHA256` string, `MD5` string, `FileOriginUrl` string, `FileOriginReferrerUrl` string, `FileOriginIP` string, `PreviousFolderPath` string, `PreviousFileName` string, `FileSize` long, `InitiatingProcessAccountDomain` string, `InitiatingProcessAccountName` string, `InitiatingProcessAccountSid` string, `InitiatingProcessAccountUpn` string, `InitiatingProcessAccountObjectId` string, `InitiatingProcessMD5` string, `InitiatingProcessSHA1` string, `InitiatingProcessSHA256` string, `InitiatingProcessFolderPath` string, `InitiatingProcessFileName` string, `InitiatingProcessFileSize` long, `InitiatingProcessVersionInfoCompanyName` string, `InitiatingProcessVersionInfoProductName` string, `InitiatingProcessVersionInfoProductVersion` string, `InitiatingProcessVersionInfoInternalFileName` string, `InitiatingProcessVersionInfoOriginalFileName` string, `InitiatingProcessVersionInfoFileDescription` string, `InitiatingProcessId` long, `InitiatingProcessCommandLine` string, `InitiatingProcessCreationTime` datetime, `InitiatingProcessIntegrityLevel` string, `InitiatingProcessTokenElevation` string, `InitiatingProcessParentId` long, `InitiatingProcessParentFileName` string, `InitiatingProcessParentCreationTime` datetime, `RequestProtocol` string, `RequestSourceIP` string, `RequestSourcePort` int, `RequestAccountName` string, `RequestAccountDomain` string, `RequestAccountSid` string, `ShareName` string, `SensitivityLabel` string, `SensitivitySubLabel` string, `IsAzureInfoProtectionApplied` boolean, `ReportId` long, `AppGuardContainerId` string, `AdditionalFields` string, `InitiatingProcessSessionId` long, `IsInitiatingProcessRemoteSession` bool, `InitiatingProcessRemoteSessionDeviceName` string, `InitiatingProcessRemoteSessionIP` string, `InitiatingProcessUniqueId` string, `LogonID` long

## DeviceImageLoadEvents

Source: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceimageloadevents-table

`Timestamp` datetime, `DeviceId` string, `DeviceName` string, `ActionType` string, `FileName` string, `FolderPath` string, `SHA1` string, `SHA256` string, `MD5` string, `FileSize` long, `InitiatingProcessAccountDomain` string, `InitiatingProcessAccountName` string, `InitiatingProcessAccountSid` string, `InitiatingProcessAccountUpn` string, `InitiatingProcessAccountObjectId` string, `InitiatingProcessIntegrityLevel` string, `InitiatingProcessTokenElevation` string, `InitiatingProcessSHA1` string, `InitiatingProcessSHA256` string, `InitiatingProcessMD5` string, `InitiatingProcessFileName` string, `InitiatingProcessFileSize` long, `InitiatingProcessVersionInfoCompanyName` string, `InitiatingProcessVersionInfoProductName` string, `InitiatingProcessVersionInfoProductVersion` string, `InitiatingProcessVersionInfoInternalFileName` string, `InitiatingProcessVersionInfoOriginalFileName` string, `InitiatingProcessVersionInfoFileDescription` string, `InitiatingProcessId` long, `InitiatingProcessCommandLine` string, `InitiatingProcessCreationTime` datetime, `InitiatingProcessFolderPath` string, `InitiatingProcessParentId` long, `InitiatingProcessParentFileName` string, `InitiatingProcessParentCreationTime` datetime, `ReportId` long, `AppGuardContainerId` string, `InitiatingProcessSessionId` long, `IsInitiatingProcessRemoteSession` bool, `InitiatingProcessRemoteSessionDeviceName` string, `InitiatingProcessRemoteSessionIP` string, `InitiatingProcessUniqueId` string

## DeviceInfo

Source: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceinfo-table

`Timestamp` datetime, `DeviceId` string, `DeviceName` string, `ClientVersion` string, `PublicIP` string, `OSArchitecture` string, `OSPlatform` string, `OSBuild` long, `IsAzureADJoined` boolean, `JoinType` string, `AadDeviceId` string, `LoggedOnUsers` string, `RegistryDeviceTag` string, `OSVersion` string, `MachineGroup` string, `ReportId` long, `OnboardingStatus` string, `AdditionalFields` string, `DeviceCategory` string, `DeviceType` string, `DeviceSubtype` string, `Model` string, `Vendor` string, `OSDistribution` string, `OSVersionInfo` string, `MergedDeviceIds` string, `MergedToDeviceId` string, `IsInternetFacing` boolean, `SensorHealthState` string, `IsExcluded` bool, `ExclusionReason` string, `ExposureLevel` string, `AssetValue` string, `DeviceManualTags` string, `DeviceDynamicTags` string, `ConnectivityType` string, `HostDeviceId` string, `AzureResourceId` string, `AwsResourceName` string, `GcpFullResourceName` string, `HardwareUuid` string, `CloudPlatforms` string, `AzureVmId` string, `AzureVmSubscriptionId` string, `IsTransient` boolean, `OsBuildRevision` string, `MitigationStatus` string, `Site` string, `DiscoverySources` string, `DeviceRoles` string, `DlpInfo` string

## DeviceLogonEvents

Source: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicelogonevents-table

`Timestamp` datetime, `DeviceId` string, `DeviceName` string, `ActionType` string, `LogonType` string, `AccountDomain` string, `AccountName` string, `AccountSid` string, `Protocol` string, `FailureReason` string, `IsLocalAdmin` boolean, `LogonId` long, `RemoteDeviceName` string, `RemoteIP` string, `RemoteIPType` string, `RemotePort` int, `InitiatingProcessAccountDomain` string, `InitiatingProcessAccountName` string, `InitiatingProcessAccountSid` string, `InitiatingProcessAccountUpn` string, `InitiatingProcessAccountObjectId` string, `InitiatingProcessIntegrityLevel` string, `InitiatingProcessTokenElevation` string, `InitiatingProcessSHA1` string, `InitiatingProcessSHA256` string, `InitiatingProcessMD5` string, `InitiatingProcessFileName` string, `InitiatingProcessFileSize` long, `InitiatingProcessVersionInfoCompanyName` string, `InitiatingProcessVersionInfoProductName` string, `InitiatingProcessVersionInfoProductVersion` string, `InitiatingProcessVersionInfoInternalFileName` string, `InitiatingProcessVersionInfoOriginalFileName` string, `InitiatingProcessVersionInfoFileDescription` string, `InitiatingProcessId` long, `InitiatingProcessCommandLine` string, `InitiatingProcessCreationTime` datetime, `InitiatingProcessFolderPath` string, `InitiatingProcessParentId` long, `InitiatingProcessParentFileName` string, `InitiatingProcessParentCreationTime` datetime, `ReportId` long, `AppGuardContainerId` string, `AdditionalFields` string, `InitiatingProcessSessionId` long, `IsInitiatingProcessRemoteSession` bool, `InitiatingProcessRemoteSessionDeviceName` string, `InitiatingProcessRemoteSessionIP` string, `InitiatingProcessUniqueId` string

## DeviceNetworkEvents

Source: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkevents-table

`Timestamp` datetime, `DeviceId` string, `DeviceName` string, `ActionType` string, `RemoteIP` string, `RemotePort` int, `RemoteUrl` string, `LocalIP` string, `LocalPort` int, `Protocol` string, `LocalIPType` string, `RemoteIPType` string, `InitiatingProcessSHA1` string, `InitiatingProcessSHA256` string, `InitiatingProcessMD5` string, `InitiatingProcessFileName` string, `InitiatingProcessFileSize` long, `InitiatingProcessVersionInfoCompanyName` string, `InitiatingProcessVersionInfoProductName` string, `InitiatingProcessVersionInfoProductVersion` string, `InitiatingProcessVersionInfoInternalFileName` string, `InitiatingProcessVersionInfoOriginalFileName` string, `InitiatingProcessVersionInfoFileDescription` string, `InitiatingProcessId` long, `InitiatingProcessCommandLine` string, `InitiatingProcessCreationTime` datetime, `InitiatingProcessFolderPath` string, `InitiatingProcessParentFileName` string, `InitiatingProcessParentId` long, `InitiatingProcessParentCreationTime` datetime, `InitiatingProcessAccountDomain` string, `InitiatingProcessAccountName` string, `InitiatingProcessAccountSid` string, `InitiatingProcessAccountUpn` string, `InitiatingProcessAccountObjectId` string, `InitiatingProcessIntegrityLevel` string, `InitiatingProcessTokenElevation` string, `ReportId` long, `AppGuardContainerId` string, `AdditionalFields` string, `InitiatingProcessSessionId` long, `IsInitiatingProcessRemoteSession` bool, `InitiatingProcessRemoteSessionDeviceName` string, `InitiatingProcessRemoteSessionIP` string, `InitiatingProcessUniqueId` string, `LogonID` long

## DeviceNetworkInfo

Source: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-devicenetworkinfo-table

`Timestamp` datetime, `DeviceId` string, `DeviceName` string, `NetworkAdapterName` string, `MacAddress` string, `NetworkAdapterType` string, `NetworkAdapterStatus` string, `TunnelType` string, `ConnectedNetworks` string, `DnsAddresses` string, `IPv4Dhcp` string, `IPv6Dhcp` string, `DefaultGateways` string, `IPAddresses` string, `ReportId` long, `NetworkAdapterVendor` string, `OnboardingStatus` string, `NetworkAdapterDnsSuffix` string

## DeviceProcessEvents

Source: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceprocessevents-table

`Timestamp` datetime, `DeviceId` string, `DeviceName` string, `ActionType` string, `FileName` string, `FolderPath` string, `SHA1` string, `SHA256` string, `MD5` string, `FileSize` long, `ProcessVersionInfoCompanyName` string, `ProcessVersionInfoProductName` string, `ProcessVersionInfoProductVersion` string, `ProcessVersionInfoInternalFileName` string, `ProcessVersionInfoOriginalFileName` string, `ProcessVersionInfoFileDescription` string, `ProcessId` long, `ProcessCommandLine` string, `ProcessIntegrityLevel` string, `ProcessTokenElevation` string, `ProcessCreationTime` datetime, `AccountDomain` string, `AccountName` string, `AccountSid` string, `AccountUpn` string, `AccountObjectId` string, `LogonId` long, `InitiatingProcessAccountDomain` string, `InitiatingProcessAccountName` string, `InitiatingProcessAccountSid` string, `InitiatingProcessAccountUpn` string, `InitiatingProcessAccountObjectId` string, `InitiatingProcessLogonId` long, `InitiatingProcessIntegrityLevel` string, `InitiatingProcessTokenElevation` string, `InitiatingProcessSHA1` string, `InitiatingProcessSHA256` string, `InitiatingProcessMD5` string, `InitiatingProcessFileName` string, `InitiatingProcessFileSize` long, `InitiatingProcessVersionInfoCompanyName` string, `InitiatingProcessVersionInfoProductName` string, `InitiatingProcessVersionInfoProductVersion` string, `InitiatingProcessVersionInfoInternalFileName` string, `InitiatingProcessVersionInfoOriginalFileName` string, `InitiatingProcessVersionInfoFileDescription` string, `InitiatingProcessId` long, `InitiatingProcessCommandLine` string, `InitiatingProcessCreationTime` datetime, `InitiatingProcessFolderPath` string, `InitiatingProcessParentId` long, `InitiatingProcessParentFileName` string, `InitiatingProcessParentCreationTime` datetime, `InitiatingProcessSignerType` string, `InitiatingProcessSignatureStatus` string, `ReportId` long, `AppGuardContainerId` string, `AdditionalFields` string, `InitiatingProcessSessionId` long, `IsInitiatingProcessRemoteSession` bool, `InitiatingProcessRemoteSessionDeviceName` string, `InitiatingProcessRemoteSessionIP` string, `CreatedProcessSessionId` long, `IsProcessRemoteSession` bool, `ProcessRemoteSessionDeviceName` string, `ProcessRemoteSessionIP` string, `ProcessUniqueId` string, `InitiatingProcessUniqueId` string, `LogonID` long

## DeviceRegistryEvents

Source: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-deviceregistryevents-table

`Timestamp` datetime, `DeviceId` string, `DeviceName` string, `ActionType` string, `RegistryKey` string, `RegistryValueType` string, `RegistryValueName` string, `RegistryValueData` string, `PreviousRegistryKey` string, `PreviousRegistryValueName` string, `PreviousRegistryValueData` string, `InitiatingProcessAccountDomain` string, `InitiatingProcessAccountName` string, `InitiatingProcessAccountSid` string, `InitiatingProcessAccountUpn` string, `InitiatingProcessAccountObjectId` string, `InitiatingProcessSHA1` string, `InitiatingProcessSHA256` string, `InitiatingProcessMD5` string, `InitiatingProcessFileName` string, `InitiatingProcessFileSize` long, `InitiatingProcessVersionInfoCompanyName` string, `InitiatingProcessVersionInfoProductName` string, `InitiatingProcessVersionInfoProductVersion` string, `InitiatingProcessVersionInfoInternalFileName` string, `InitiatingProcessVersionInfoOriginalFileName` string, `InitiatingProcessVersionInfoFileDescription` string, `InitiatingProcessId` long, `InitiatingProcessCommandLine` string, `InitiatingProcessCreationTime` datetime, `InitiatingProcessFolderPath` string, `InitiatingProcessParentId` long, `InitiatingProcessParentFileName` string, `InitiatingProcessParentCreationTime` datetime, `InitiatingProcessIntegrityLevel` string, `InitiatingProcessTokenElevation` string, `ReportId` long, `AppGuardContainerId` string, `InitiatingProcessSessionId` long, `IsInitiatingProcessRemoteSession` bool, `InitiatingProcessRemoteSessionDeviceName` string, `InitiatingProcessRemoteSessionIP` string, `InitiatingProcessUniqueId` string

## EmailAttachmentInfo

Source: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailattachmentinfo-table

`Timestamp` datetime, `NetworkMessageId` string, `SenderFromAddress` string, `SenderDisplayName` string, `SenderObjectId` string, `RecipientEmailAddress` string, `RecipientObjectId` string, `FileName` string, `FileType` string, `FileExtension` string, `SHA256` string, `FileSize` long, `ThreatTypes` string, `ThreatNames` string, `DetectionMethods` string, `ReportId` string, `AdditionalFields` string

## EmailEvents

Source: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailevents-table

`Timestamp` datetime, `NetworkMessageId` string, `InternetMessageId` string, `SenderMailFromAddress` string, `SenderFromAddress` string, `SenderDisplayName` string, `SenderObjectId` string, `SenderMailFromDomain` string, `SenderFromDomain` string, `SenderIPv4` string, `SenderIPv6` string, `RecipientEmailAddress` string, `RecipientObjectId` string, `Subject` string, `EmailClusterId` long, `EmailDirection` string, `DeliveryAction` string, `DeliveryLocation` string, `ThreatTypes` string, `ThreatNames` string, `DetectionMethods` string, `ConfidenceLevel` string, `BulkComplaintLevel` int, `EmailAction` string, `EmailActionPolicy` string, `EmailActionPolicyGuid` string, `AuthenticationDetails` string, `AttachmentCount` int, `UrlCount` int, `EmailLanguage` string, `Connectors` string, `OrgLevelAction` string, `OrgLevelPolicy` string, `UserLevelAction` string, `UserLevelPolicy` string, `ReportId` string, `AdditionalFields` string, `LatestDeliveryLocation` string, `LatestDeliveryAction` string, `OriginalThreatTypes` string, `OriginalDetectionMethods` string, `OriginalConfidenceLevel` string, `DistributionList` string, `ExchangeTransportRule` string, `ForwardingInformation` string, `Context` string, `To` string, `Cc` string, `ThreatClassification` string, `RecipientDomain` string, `EmailSize` long, `IsFirstContact` int

## EmailPostDeliveryEvents

Source: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailpostdeliveryevents-table

`Timestamp` datetime, `NetworkMessageId` string, `InternetMessageId` string, `Action` string, `ActionType` string, `ActionTrigger` string, `ApproverUpn` string, `ActionResult` string, `RecipientEmailAddress` string, `DeliveryLocation` string, `ThreatTypes` string, `DetectionMethods` string, `ReportId` string, `SenderFromAddress` string, `EmailDirection` string, `SourceLocation` string

## EmailUrlInfo

Source: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-emailurlinfo-table

`Timestamp` datetime, `NetworkMessageId` string, `Url` string, `UrlDomain` string, `UrlLocation` string, `UrlChainId` string, `UrlChainPosition` int, `ReportId` string

## IdentityLogonEvents

Source: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-identitylogonevents-table

`Timestamp` datetime, `ActionType` string, `Application` string, `LogonType` string, `Protocol` string, `FailureReason` string, `AccountName` string, `AccountDomain` string, `AccountUpn` string, `AccountSid` string, `AccountObjectId` string, `AccountDisplayName` string, `DeviceName` string, `DeviceType` string, `OSPlatform` string, `IPAddress` string, `Port` int, `DestinationDeviceName` string, `DestinationIPAddress` string, `DestinationPort` int, `TargetDeviceName` string, `TargetAccountDisplayName` string, `Location` string, `Isp` string, `ReportId` string, `AdditionalFields` dynamic

## UrlClickEvents

Source: https://learn.microsoft.com/en-us/defender-xdr/advanced-hunting-urlclickevents-table

`Timestamp` datetime, `Url` string, `ActionType` string, `AccountUpn` string, `Workload` string, `NetworkMessageId` string, `ThreatTypes` string, `DetectionMethods` string, `IPAddress` string, `IsClickedThrough` bool, `UrlChain` string, `ReportId` string, `AppName` string, `AppVersion` string, `SourceId` string, `TenantId` string, `Type` string, `SourceSystem` string, `TimeGenerated` datetime
