import { readFileSync } from 'node:fs'
import { fileURLToPath } from 'node:url'
import Ajv2020 from 'ajv/dist/2020.js'
import addFormats from 'ajv-formats'

const manifestSchemaUrl = new URL('../../../contracts/module-registration/v1/manifest.schema.json', import.meta.url)
const manifestSchema = JSON.parse(readFileSync(fileURLToPath(manifestSchemaUrl), 'utf8'))
const capabilitySchemaUrl = new URL('../../../contracts/capability-discovery/v1/capability.schema.json', import.meta.url)
const capabilitySchema = JSON.parse(readFileSync(fileURLToPath(capabilitySchemaUrl), 'utf8'))
const capabilityListSchemaUrl = new URL('../../../contracts/capability-discovery/v1/capability-list.schema.json', import.meta.url)
const capabilityListSchema = JSON.parse(readFileSync(fileURLToPath(capabilityListSchemaUrl), 'utf8'))

function freezeIssues(errors = []) {
  return Object.freeze(errors.map((error) => Object.freeze({
    instancePath: error.instancePath,
    keyword: error.keyword,
    message: error.message,
  })))
}

function runValidation(validate, value) {
  const valid = validate(value)
  return Object.freeze({
    valid,
    errors: valid ? Object.freeze([]) : freezeIssues(validate.errors),
  })
}

/** Builds a local-only validator for the manifest and its optional health shape. */
export function createContractValidator() {
  const ajv = new Ajv2020({ allErrors: true })
  addFormats(ajv, ['date-time'])

  const validateManifest = ajv.compile(manifestSchema)
  const validateHealth = ajv.compile(manifestSchema.properties.health)
  ajv.addSchema(capabilitySchema)
  const validateCapability = ajv.getSchema(capabilitySchema.$id)
  const validateCapabilityList = ajv.compile(capabilityListSchema)

  return Object.freeze({
    validateManifest: (value) => runValidation(validateManifest, value),
    validateHealth: (value) => runValidation(validateHealth, value),
    validateCapability: (value) => runValidation(validateCapability, value),
    validateCapabilityList: (value) => runValidation(validateCapabilityList, value),
  })
}
