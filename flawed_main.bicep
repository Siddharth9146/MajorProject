@description('Location for all resources.')
param location string = resourceGroup().location

// 1. The Database
// Deploys immediately because it has no dependencies.
resource sqlServer 'Microsoft.Sql/servers@2022-05-01-preview' = {
  name: 'vulnerable-sql-server'
  location: location
  properties: {
    administratorLogin: 'adminUser'
    administratorLoginPassword: 'ComplexPassword123!'
  }
}

// 2. The Network Security Group (NSG)
// Intended to secure the database, but missing the explicit or implicit dependency link.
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
