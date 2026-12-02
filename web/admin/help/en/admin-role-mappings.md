# Administrator roles

A role mapping gives the members of an identity provider group one of the three admin roles.

- **System Administrator** manages infrastructure: identity providers, rays, applications, certificates and settings.
- **Policy Administrator** manages policies and decides who may use applications.
- **Auditor** reads everything and can replay recordings, but changes nothing.

A System Administrator can make an application reachable but cannot grant access to it; a Policy Administrator can grant access but cannot change where an application points.
