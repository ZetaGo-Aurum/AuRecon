# SPDX-License-Identifier: GPL-3.0-or-later OR LicenseRef-AuRecon-Gold-1.0
@{
    ExcludeRules = @(
        'PSAvoidUsingWriteHost' # an installer talks to the person in front of it
        'PSUseShouldProcessForStateChangingFunctions' # its helpers are not commands of their own
    )
}
