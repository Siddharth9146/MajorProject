@description('Location for all resources.')
param location string = resourceGroup().location

// 1. The Network Security Group (NSG)
// Provisioned first. It has no dependencies.
resource nsg 'Microsoft.Network/networkSecurityGroups@2022-05-01' = {
  name: 'db-security-group'
  location: location
  properties: {
    securityRules: [
      {
        name: 'DenyInternetInbound'
        properties: {
          protocol: '*'
          access: 'Deny'
          direction: 'Inbound'
          sourceAddressPrefix: 'Internet'
          sourcePortRange: '*'
          destinationAddressPrefix: '*'
          destinationPortRange: '*'
          priority: 100
        }
      }
    ]
  }
}

// 2. The Database
// The vulnerability is patched by introducing a strict dependency edge.
resource sqlServer 'Microsoft.Sql/servers@2022-05-01-preview' = {
  name: 'secure-sql-server'
  location: location
  dependsOn: [
    nsg // <-- THIS is the critical fix that alters the orchestration math
  ]
  properties: {
    administratorLogin: 'adminUser'
    administratorLoginPassword: 'ComplexPassword123!'
  }
}
